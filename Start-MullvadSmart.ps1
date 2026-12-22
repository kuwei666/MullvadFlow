#requires -Version 5.1
<#
    Mullvad 智能分流 · 启动/停止/状态
    架构：浏览器/系统代理 -> mihomo 主实例（Mullvad 排除，国内经物理网卡直连）
                            -> 国外流量 -> mihomo 桥实例（不排除，独立 DNS，绑定 Mullvad 网卡，内核态 WireGuard 直出）
   用法：
      .\Start-MullvadSmart.ps1                 启动（自动 UAC 提权）
      .\Start-MullvadSmart.ps1 -ExcludeCnApps  启动并把 cn-apps.txt 里的国内软件加入拆分隧道排除
      .\Start-MullvadSmart.ps1 -Status         查看状态（无需管理员）
      .\Start-MullvadSmart.ps1 -Stop           关闭分流并还原系统代理/DNS
      .\Start-MullvadSmart.ps1 -FullExit       停止分流并完整退出 Mullvad（断开 + 托盘 + 服务，GUI「关闭分流」走这条）
#>
[CmdletBinding()]
param(
    [switch]$Start,
    [switch]$Stop,
    [switch]$FullExit,
    [switch]$Status,
    [switch]$ExcludeCnApps,
    [switch]$NoDirectApps,
    [string]$DirectAppsFile = '',
    [switch]$NoSystemProxy,
    [switch]$NoSystemDns,
    [switch]$SystemDns,
    [switch]$NoCleanup,
    [switch]$NoWatch,
    [switch]$SelfHeal
)

$ErrorActionPreference = 'Continue'
$Root = $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }

$Core       = Join-Path $Root 'core'
$BridgeData = Join-Path $Core 'data-bridge'
$ExeMain    = Join-Path $Core 'mihomo.exe'
$ExeBridge  = Join-Path $Core 'mihomo-bridge.exe'
$CfgMain    = Join-Path $Core 'config.yaml'
$CfgBridge  = Join-Path $Core 'bridge.yaml'
$LogDir     = Join-Path $Root 'logs'
$StateDir   = Join-Path $Root 'state'
$DnsBackup  = Join-Path $StateDir 'dns-backup.json'
$CnAppList  = Join-Path $Root 'cn-apps.txt'
$GameAppScript = Join-Path $Root 'Get-GameAppList.ps1'
$DefaultDirectAppsFile = Join-Path $Root 'direct-apps.txt'
$CleanupScript = Join-Path $Root 'Clear-Cache.ps1'
$Mullvad    = 'C:\Program Files\Mullvad VPN\resources\mullvad.exe'
$ProxyAddr  = '127.0.0.1:7890'
$ProxyOverrideValue = '<local>;127.*;10.*;172.16.*;192.168.*;100.64.*'
$BridgePort = 17891
$MainPort   = 7890
$MullvadSvcName = 'MullvadVPN'
$MullvadInstallDir = 'C:\Program Files\Mullvad VPN'
$MullvadTrayPath = Join-Path $MullvadInstallDir 'Mullvad VPN.exe'

$ProxyBackup = Join-Path $StateDir 'proxy-backup.json'
$MyStartUtc  = [DateTime]::UtcNow
$script:GuardQueryFailed = $false
$script:WatchStartOk = $true
# 互斥体名字由安装目录路径推导，同一目录的启动、停止、自愈共用一把锁
$_h = [Security.Cryptography.MD5]::Create()
$LockName = 'Local\MullvadSmart-' + ([BitConverter]::ToString($_h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant()))).Replace('-', '').Substring(0, 16))
$_h.Dispose()

# ---- 可选：禁用 Wi-Fi SSID 名单（config\blocked-ssids.txt，每行一个关键字，默认留空）----
function Test-BlockedSsid {
    param([string]$Ssid)
    if ([string]::IsNullOrWhiteSpace($Ssid)) { return $false }
    $cfg = Join-Path $Root 'config\blocked-ssids.txt'
    if (-not (Test-Path -LiteralPath $cfg -PathType Leaf)) { return $false }
    foreach ($ln in (Get-Content -LiteralPath $cfg -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $pat = $ln.Trim()
        if ([string]::IsNullOrWhiteSpace($pat) -or $pat.StartsWith('#')) { continue }
        if ($Ssid -like ('*' + $pat + '*')) { return $true }
    }
    return $false
}
$wifis = & netsh wlan show interfaces 2>$null
$matchedBlockedSsid = ''
foreach ($l in $wifis) {
    if ($l -match '^\s*SSID\s*:\s*(.+)$') {
        $cand = $Matches[1].Trim()
        if (Test-BlockedSsid -Ssid $cand) { $matchedBlockedSsid = $cand; break }
    }
}
if ($matchedBlockedSsid -and -not ($Stop -or $FullExit -or $Status)) {
    Write-Host ""
    Write-Host ("  当前 SSID（$matchedBlockedSsid）命中 config\blocked-ssids.txt —— 按配置不启动任何代理 / VPN 组件。") -ForegroundColor Yellow
    Write-Host "  请切换到其他网络后再运行本脚本，或修改 config\blocked-ssids.txt。" -ForegroundColor Yellow
    Write-Host ""
    exit 2
}
function Write-Head($t) { Write-Host ""; Write-Host "== $t ==" -ForegroundColor Cyan }
function Write-Ok($t)   { Write-Host "  [OK]   $t" -ForegroundColor Green }
function Write-Warn2($t){ Write-Host "  [WARN] $t" -ForegroundColor Yellow }
function Write-Err2($t) { Write-Host "  [FAIL] $t" -ForegroundColor Red }
# 全程落盘：GUI 只显示实时流，文件里能看到完整过程（含报错），排查用
try { Start-Transcript -Path (Join-Path $Root 'logs\script-transcript.log') -Force -Append | Out-Null } catch { }

function Test-TcpPort {
    param([int]$Port, [string]$Target = '127.0.0.1', [int]$TimeoutMs = 800)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($Target, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar)
        return $true
    } catch { return $false } finally { $c.Close() }
}

# ---- mullvad CLI 调用层 ----
# 事实：提权进程连接 daemon 管理管道会被拒（transport error / os error 5），普通权限可以。
# 所以：先直接调；命中 transport error 就借 explorer.exe 的中等权限令牌，用 CreateProcessAsUser
# 以普通权限重跑 CLI，输出落盘读回。所有 & $Mullvad 调用点都收口到这里。
# P/Invoke 使用预编译 DLL（lib\W.K.dll），避免提权时依赖临时目录和编译器。
if (-not ('W.K' -as [type])) {
    try {
        $dll = Join-Path $Root 'lib\W.K.dll'
        if (Test-Path $dll) { [void][Reflection.Assembly]::LoadFrom($dll) }
    } catch { }
}
function Start-MediumMullvadCli {
    param([string[]]$CmdArgs, [string]$OutFile, [int]$TimeoutSec = 20, [Diagnostics.Stopwatch]$Timer)
    if (-not $Timer) { $Timer = [Diagnostics.Stopwatch]::StartNew() }
    # 找一个中等权限（普通登录会话）的宿主进程借令牌：Get-Process 在提权上下文可能枚举不到，用 CIM
    $explorer = $null
    try {
        $mySession = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        foreach ($nm in @('explorer.exe', 'ctfmon.exe', 'dwm.exe', 'sihost.exe', 'StartMenuExperienceHost.exe')) {
            $remaining = [math]::Floor($TimeoutSec - $Timer.Elapsed.TotalSeconds)
            if ($remaining -lt 1) { return $false }
            $cand = Get-CimInstance Win32_Process -Filter ("Name='" + $nm + "'") -OperationTimeoutSec $remaining -ErrorAction SilentlyContinue |
                Where-Object { [int]$_.SessionId -eq $mySession } | Select-Object -First 1
            if ($cand) { $explorer = [pscustomobject]@{ Id = [int]$cand.ProcessId; Name = $nm }; break }
        }
    } catch { }
    if (-not $explorer) { return $false }
    $hp = [W.K]::OpenProcess(0x0400, $false, $explorer.Id)
    if ($hp -eq [IntPtr]::Zero) { return $false }
    $tok = [IntPtr]::Zero; $dup = [IntPtr]::Zero
    if (-not [W.K]::OpenProcessToken($hp, 0x000A, [ref]$tok)) { [W.K]::CloseHandle($hp) | Out-Null; return $false }
    [W.K]::CloseHandle($hp) | Out-Null
    if (-not [W.K]::DuplicateTokenEx($tok, 0x02000000, [IntPtr]::Zero, 2, 1, [ref]$dup)) { [W.K]::CloseHandle($tok) | Out-Null; return $false }
    [W.K]::CloseHandle($tok) | Out-Null
    $bat = $OutFile + '.cmd'
    try {
        $line = '"' + $Mullvad + '" ' + (($CmdArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
        [IO.File]::WriteAllText($bat, ('@echo off' + "`r`n" + $line + ' > "' + $OutFile + '" 2>&1'), [Text.Encoding]::ASCII)
        $si = New-Object W.K+STARTUPINFO
        $si.cb = [Runtime.InteropServices.Marshal]::SizeOf($si)
        $pi = New-Object W.K+PROCESS_INFORMATION
        if ($Timer.Elapsed.TotalSeconds -ge $TimeoutSec) { return $false }
        $ok = [W.K]::CreateProcessAsUser($dup, 'C:\Windows\System32\cmd.exe', ('cmd.exe /c "' + $bat + '"'), [IntPtr]::Zero, [IntPtr]::Zero, $false, 0x08000000, [IntPtr]::Zero, $null, [ref]$si, [ref]$pi)
        if (-not $ok) { return $false }
        [W.K]::CloseHandle($pi.hThread) | Out-Null
        try {
            $ms = [Math]::Max(0, [int]($TimeoutSec * 1000 - $Timer.ElapsedMilliseconds))
            $wait = [W.K]::WaitForSingleObject($pi.hProcess, [uint32]$ms)
            if ($wait -ne 0) {
                # cmd 启动时已创建输出文件，超时不能把它当作完成信号。
                if ($wait -eq 258 -and $pi.dwProcessId) { & taskkill.exe /PID $pi.dwProcessId /T /F 2>$null | Out-Null }
                Write-Warn2 '普通权限 CLI 等待超时或失败'
                return $false
            }
            return (Test-Path $OutFile)
        } finally { [W.K]::CloseHandle($pi.hProcess) | Out-Null }
    } finally {
        [W.K]::CloseHandle($dup) | Out-Null
        Remove-Item $bat -Force -ErrorAction SilentlyContinue
    }
}
function Invoke-MullvadCli {
    param([string[]]$CmdArgs, [int]$TimeoutSec = 20)
    # 直接调用和令牌回退共享限时。异步排空两个管道，避免输出堵塞进程。
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $proc = New-Object Diagnostics.Process
    try {
        $proc.StartInfo.FileName = $Mullvad
        $proc.StartInfo.Arguments = (($CmdArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
        $proc.StartInfo.UseShellExecute = $false
        $proc.StartInfo.CreateNoWindow = $true
        $proc.StartInfo.RedirectStandardOutput = $true
        $proc.StartInfo.RedirectStandardError = $true
        [void]$proc.Start()
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        $ms = [Math]::Max(0, [int]($TimeoutSec * 1000 - $timer.ElapsedMilliseconds))
        if (-not $proc.WaitForExit($ms)) {
            try { $proc.Kill() } catch { }
            Write-Warn2 ("mullvad " + $CmdArgs[0] + " 调用超时（$TimeoutSec 秒）")
            return ''
        }
        $ms = [Math]::Max(0, [int]($TimeoutSec * 1000 - $timer.ElapsedMilliseconds))
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), $ms)) { return '' }
        $direct = ($stdout.Result + "`n" + $stderr.Result).Trim()
        # disconnect 成功时可以没有输出，避免重复发送。
        if ($direct -notmatch 'transport error|os error' -and ($direct -or $proc.ExitCode -eq 0)) { return $direct }
    } catch { Write-Warn2 ('CLI 直接调用失败：' + $_.Exception.Message) }
    finally { $proc.Dispose() }

    $f = Join-Path $StateDir ('mvcli-' + [guid]::NewGuid().ToString('N') + '.txt')
    try {
        if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
        if (Start-MediumMullvadCli -CmdArgs $CmdArgs -OutFile $f -TimeoutSec $TimeoutSec -Timer $timer) {
            $r = Get-Content $f -Raw -ErrorAction SilentlyContinue
            if ($r) { return $r.Trim() }
        }
    } catch { Write-Warn2 ('CLI 令牌回退失败：' + $_.Exception.Message) }
    finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
    return ''
}

function Get-MullvadStatus {
    if (-not (Test-Path $Mullvad)) { return 'MISSING' }
    $o = (Invoke-MullvadCli -CmdArgs @('status')).Trim()
    if ($o -match '^Connected(?:\s|$)') { return 'Connected' }
    if ($o -match '^Connecting') { return 'Connecting' }
    return 'Disconnected'
}

function Ensure-AntiCensorship {
    $settings = (& $Mullvad anti-censorship get 2>&1 | Out-String)
    $mode = 'unknown'
    if ($LASTEXITCODE -eq 0 -and $settings -match '(?m)^\s*(?:anti-censorship\s+)?mode:\s*(\S+)') {
        $mode = $Matches[1]
    } else { Write-Warn2 '无法确认 anti-censorship 模式，检查当前隧道是否使用 QUIC' }
    $verboseStatus = (Invoke-MullvadCli -CmdArgs @('status','-v')).Trim()
    $activeQuic = ($verboseStatus -match '^Connected(?:\s|$)' -and $verboseStatus -match '\bQuic\b')
    if ($mode -notin @('auto','quic') -and -not $activeQuic) { return }

    Write-Warn2 "anti-censorship 模式为 $mode，手机热点下 QUIC 可能出现黑洞，切换到 shadowsocks"
    & $Mullvad anti-censorship set mode shadowsocks 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warn2 '设置 shadowsocks 失败，跳过强制重连'; return }
    if ($activeQuic) {
        Write-Warn2 '当前隧道正在使用 QUIC，执行重连以应用 shadowsocks'
        & $Mullvad reconnect 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warn2 'Mullvad 重连请求失败' }
        else { Start-Sleep -Seconds 2 }
    }
}

function Ensure-MullvadConnected {
    $s = Get-MullvadStatus
    if ($s -eq 'MISSING') { Write-Err2 "找不到 mullvad.exe（$Mullvad）"; return $false }
    if ($s -ne 'Connected') {
        Write-Host '  正在连接 Mullvad 并等待网卡 IPv4...' -ForegroundColor DarkGray
        & $Mullvad connect | Out-Null
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 90) {
        if ($s -eq 'Connected' -and (Get-NetIPAddress -InterfaceAlias 'Mullvad' -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
            Start-Sleep -Seconds 2  # 等 Mullvad 完成 MTU 探测
            $v = (& $Mullvad status -v 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0 -and $v -match '^Connected(?:\s|$)' -and
                (Get-NetIPAddress -InterfaceAlias 'Mullvad' -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
                Write-Ok 'Mullvad 已连接，网卡 IPv4 就绪'
                $m = [regex]::Match($v, 'Relay:\s*(\S+)')
                if ($m.Success) { Write-Ok "当前中继 $($m.Groups[1].Value)" }
                return $true
            }
        }
        Start-Sleep -Seconds 1
        $s = Get-MullvadStatus
    }
    Write-Err2 '90 秒内未确认 Mullvad 已连接且网卡 IPv4 就绪'
    return $false
}

# 等 mullvad CLI 可用：服务刚起来时守护进程还没就绪，status 会打不开管理接口
function Wait-MullvadCli {
    param([int]$TimeoutSec = 40)
    for ($i = 1; $i -le $TimeoutSec; $i++) {
        $o = (& $Mullvad status 2>&1 | Out-String).Trim()
        if ($o -match '^(Connected|Connecting|Disconnected)') {
            if ($i -gt 1) { Write-Ok ("mullvad CLI 已可用（等待 $i 秒）") }
            return $true
        }
        Start-Sleep -Seconds 1
    }
    Write-Err2 'mullvad CLI 在限时内没有就绪'
    return $false
}

# 完整退出后服务处于 Stopped：启动时先把服务拉起来，等 CLI 可用再连接。
# 只 Start-Service，绝不改启动类型（原启动类型原样保留）。
function Start-MullvadServiceIfNeeded {
    $svc = Get-Service -Name $MullvadSvcName -ErrorAction SilentlyContinue
    if (-not $svc) { Write-Warn2 "没有 $MullvadSvcName 服务（Mullvad 客户端可能没装）"; return $false }
    if ($svc.Status -eq 'Running') { Write-Ok 'MullvadVPN 服务已在运行'; return $true }
    if ([string]$svc.StartType -ieq 'Disabled') {
        Write-Err2 'MullvadVPN 服务启动类型是 Disabled —— 按约定不擅自修改启动类型，请手动改回后再开启'
        return $false
    }
    Write-Host '  启动 MullvadVPN 服务（保留原有启动类型）...' -ForegroundColor DarkGray
    try { Start-Service -Name $MullvadSvcName -ErrorAction Stop } catch { Write-Err2 ('启动 MullvadVPN 服务失败：' + $_.Exception.Message); return $false }
    $running = $false
    for ($i = 1; $i -le 30; $i++) {
        if ((Get-Service -Name $MullvadSvcName -ErrorAction SilentlyContinue).Status -eq 'Running') { $running = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $running) { Write-Err2 'MullvadVPN 服务没有进入 Running'; return $false }
    Write-Ok 'MullvadVPN 服务已启动（启动类型未变）'
    return (Wait-MullvadCli -TimeoutSec 40)
}

# 按安装路径退出 Mullvad VPN 托盘程序：只动 C:\Program Files\Mullvad VPN 下的进程，避免按名称通杀
function Get-MullvadTrayProcesses {
    Get-CimInstance Win32_Process -Filter "Name='Mullvad VPN.exe'" -ErrorAction Stop |
        Where-Object { $_.ExecutablePath -ieq $MullvadTrayPath }
}

function Stop-MullvadTray {
    $timer = $null
    do {
        try { $procs = @(Get-MullvadTrayProcesses) }
        catch { Write-Err2 ('查询托盘进程失败：' + $_.Exception.Message); return $false }
        if ($procs.Count -eq 0) { Write-Ok 'Mullvad VPN 托盘已退出（或本来就没在跑）'; return $true }
        if ($timer -and $timer.ElapsedMilliseconds -ge 3000) {
            Write-Err2 ('托盘进程仍在：pid ' + ($procs.ProcessId -join ','))
            return $false
        }
        foreach ($p in $procs) {
            $pr = Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue
            if (-not $pr -or $pr.HasExited) { Write-Ok ('托盘进程 pid ' + $p.ProcessId + ' 已退出'); continue }
            $prPath = $null
            try { $prPath = $pr.Path } catch { $prPath = $null }
            if ($prPath -and ($prPath -ine $MullvadTrayPath)) { continue }
            if (-not $timer) {
                try {
                    if ($pr.MainWindowHandle -ne [IntPtr]::Zero -and $pr.CloseMainWindow() -and $pr.WaitForExit(3000)) {
                        Write-Ok ('托盘进程 pid ' + $p.ProcessId + ' 已友好退出')
                        continue
                    }
                } catch { }
            }
            try {
                if ($pr.HasExited) { Write-Ok ('托盘进程 pid ' + $p.ProcessId + ' 已退出'); continue }
                Stop-Process -InputObject $pr -Force -ErrorAction Stop
                Write-Warn2 ('托盘进程 pid ' + $p.ProcessId + ' 已强制结束')
            } catch {
                $remaining = Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue
                if (-not $remaining -or $pr.HasExited) {
                    Write-Ok ('托盘进程 pid ' + $p.ProcessId + ' 已退出')
                } else {
                    Write-Warn2 ('结束托盘进程 pid ' + $p.ProcessId + ' 失败，将复查：' + $_.Exception.Message)
                }
            }
        }
        if (-not $timer) { $timer = [Diagnostics.Stopwatch]::StartNew() }
        Start-Sleep -Milliseconds 200
    } while ($true)
}

# 断开请求限时执行。即使 CLI 无法确认断开，也继续退出托盘并停服务。
function Stop-MullvadComplete {
    Write-Head '完整退出 Mullvad（断开 → 托盘 → 服务）'
    $svc = Get-Service -Name $MullvadSvcName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        try {
            Write-Host '  请求 Mullvad 断开...' -ForegroundColor DarkGray
            $reply = Invoke-MullvadCli -CmdArgs @('disconnect') -TimeoutSec 10
            if ($reply) { Write-Host ("  mullvad disconnect: " + $reply) -ForegroundColor DarkGray }
        } catch { Write-Warn2 ('请求断开失败，继续退出：' + $_.Exception.Message) }
    }
    try { [void](Stop-MullvadTray) }
    catch { Write-Warn2 ('退出托盘失败，继续停服务：' + $_.Exception.Message) }

    $svc = Get-Service -Name $MullvadSvcName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') {
        Write-Host '  停止 MullvadVPN 服务（启动类型不变）...' -ForegroundColor DarkGray
        try {
            if ($svc.Status -ne 'StopPending') { $svc.Stop() }
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        } catch { Write-Warn2 ('停服务或等待超时，按终态复核：' + $_.Exception.Message) }
    }

    # 只以最终托盘进程和服务状态判定完整退出。
    $ok = $true
    try { $left = @(Get-MullvadTrayProcesses) }
    catch { Write-Err2 ('复核托盘进程失败：' + $_.Exception.Message); return $false }
    if ($left.Count -gt 0) { Write-Err2 ('Mullvad VPN 托盘进程仍在：pid ' + (($left | ForEach-Object { $_.ProcessId }) -join ',')); $ok = $false }
    $final = Get-Service -Name $MullvadSvcName -ErrorAction SilentlyContinue
    if (-not $final) { Write-Err2 '无法确认 MullvadVPN 服务状态'; $ok = $false }
    elseif ($final.Status -ne 'Stopped') { Write-Err2 ('MullvadVPN 服务仍为 ' + $final.Status); $ok = $false }
    else { Write-Ok 'MullvadVPN 服务已停止' }
    return $ok
}

function Get-ExcludedApps {
    param([switch]$RequireEnabled)
    $res = @()
    $o = (& $Mullvad split-tunnel get 2>&1 | Out-String)
    if ($RequireEnabled -and ($LASTEXITCODE -ne 0 -or $o -notmatch '(?m)^\s*Split tunneling state:\s*on\s*$')) {
        throw '无法复核拆分隧道状态和排除名单，停止启动双实例'
    }
    foreach ($line in ($o -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^[A-Za-z]:\\' -or $t -match '^\\\\') { $res += $t }
    }
    return $res
}

function Read-DirectAppListFile {
    param([string]$FilePath)
    $out = @()
    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return $out }
    foreach ($line in (Get-Content -LiteralPath $FilePath -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $t = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($t) -or $t.StartsWith('#')) { continue }
        $out += $t
    }
    return $out
}

function Resolve-SafeDirectAppPaths {
    param([string[]]$Candidates)
    $corePrefix = ([IO.Path]::GetFullPath($Core).TrimEnd('\') + '\')
    $bridgeFull = [IO.Path]::GetFullPath($ExeBridge)
    $mainFull   = [IO.Path]::GetFullPath($ExeMain)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $safe = New-Object 'System.Collections.Generic.List[string]'
    foreach ($raw in @($Candidates)) {
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $t = $raw.Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($t) -or $t.StartsWith('#')) { continue }
        $t = [Environment]::ExpandEnvironmentVariables($t)
        if ($t -match '[\*\?]') { continue }
        if ($t -notmatch '^[A-Za-z]:\\') { continue }
        if ($t -notmatch '(?i)\.exe$') { continue }
        if (-not (Test-Path -LiteralPath $t -PathType Leaf)) { continue }
        try {
            $full = [IO.Path]::GetFullPath($t)
            if ($full -match '^[a-z]:\\') { $full = $full.Substring(0, 1).ToUpperInvariant() + $full.Substring(1) }
            $attr = [IO.File]::GetAttributes($full)
            if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        } catch { continue }
        $leaf = [IO.Path]::GetFileName($full)
        if ($full -ieq $bridgeFull -or $full -ieq $mainFull) { continue }
        if ($leaf -imatch '^mihomo') { continue }
        if ($full.StartsWith($corePrefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($seen.Add($full)) { $safe.Add($full) }
    }
    return @($safe)
}

function Add-SplitTunnelAppBatch {
    param([string[]]$Paths, [string]$Label)
    $safe = @(Resolve-SafeDirectAppPaths -Candidates $Paths)
    if ($safe.Count -eq 0) { return }
    $cur = @(Get-ExcludedApps -RequireEnabled)
    $curSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $cur) { [void]$curSet.Add($c) }
    $add = @($safe | Where-Object { -not $curSet.Contains($_) })
    if ($add.Count -eq 0) {
        Write-Ok "$Label 均已在排除名单（共 $($safe.Count) 项）"
    } else {
        foreach ($p in $add) {
            & $Mullvad split-tunnel app add $p 2>&1 | Out-Null
        }
        $after = @(Get-ExcludedApps -RequireEnabled)
        $afterSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($a in $after) { [void]$afterSet.Add($a) }
        $miss = @($add | Where-Object { -not $afterSet.Contains($_) })
        Write-Ok "$Label 排除：新增 $($add.Count - $miss.Count) 个（合计 $($safe.Count) 项）"
        if ($miss.Count -gt 0) { Write-Warn2 ("这几个没加上：" + ($miss -join '; ')) }
    }
    $cs2Targets = @($safe | Where-Object { [IO.Path]::GetFileName($_) -ieq 'cs2.exe' })
    if ($cs2Targets.Count -gt 0) {
        $check = @(Get-ExcludedApps -RequireEnabled)
        $cs2Ok = @($cs2Targets | Where-Object { $t = $_; @($check | Where-Object { $_ -ieq $t }).Count -gt 0 })
        if ($cs2Ok.Count -eq $cs2Targets.Count) { Write-Ok ('已确认 CS2 直连排除：' + ($cs2Ok -join '; ')) }
        else { Write-Warn2 '检测到已安装 cs2.exe 但未能确认加入 Mullvad 排除名单' }
    }
}

function Ensure-SplitTunnel {
    $enabled = '(?m)^\s*Split tunneling state:\s*on\s*$'
    $state = (& $Mullvad split-tunnel get 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $state -notmatch $enabled) {
        Write-Warn2 '未确认拆分隧道已开启，尝试开启并复核'
        & $Mullvad split-tunnel set on 2>&1 | Out-Null
        $state = (& $Mullvad split-tunnel get 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0 -or $state -notmatch $enabled) {
            throw '无法确认拆分隧道已开启，停止启动双实例'
        }
        Write-Ok '已确认拆分隧道开启'
    }
    $ex = @(Get-ExcludedApps -RequireEnabled)
    if (@($ex | Where-Object { $_ -ieq $ExeMain }).Count -eq 0) {
        & $Mullvad split-tunnel app add $ExeMain 2>&1 | Out-Null
        $ex = @(Get-ExcludedApps -RequireEnabled)
        if (@($ex | Where-Object { $_ -ieq $ExeMain }).Count -eq 0) { throw "主实例加入排除失败，停止启动：$ExeMain" }
    }
    if (@($ex | Where-Object { $_ -ieq $ExeBridge }).Count -gt 0) {
        & $Mullvad split-tunnel app remove $ExeBridge 2>&1 | Out-Null
        $ex = @(Get-ExcludedApps -RequireEnabled)
        if (@($ex | Where-Object { $_ -ieq $ExeBridge }).Count -gt 0 -or @($ex | Where-Object { $_ -ieq $ExeMain }).Count -eq 0) {
            throw '移除桥实例排除后复核失败，停止启动双实例'
        }
    }
    Write-Ok '已确认主实例被排除，桥实例走 Mullvad 隧道'

    if (-not $NoDirectApps) {
        $directCandidates = @()
        if (Test-Path -LiteralPath $GameAppScript -PathType Leaf) {
            try { $directCandidates += @(& $GameAppScript -Quiet 2>$null | Where-Object { $_ -is [string] }) }
            catch { Write-Warn2 ('自动发现游戏程序失败：' + $_.Exception.Message) }
        }
        $df = if (-not [string]::IsNullOrWhiteSpace($DirectAppsFile)) { $DirectAppsFile } else { $DefaultDirectAppsFile }
        if (Test-Path -LiteralPath $df -PathType Leaf) {
            $directCandidates += @(Read-DirectAppListFile -FilePath $df)
        }
        Add-SplitTunnelAppBatch -Paths $directCandidates -Label '游戏/直连应用(Steam/CS2/MC)'
    } else {
        Write-Warn2 '按 -NoDirectApps 跳过游戏/直连应用自动排除'
    }

    if ($ExcludeCnApps) {
        if (-not (Test-Path -LiteralPath $CnAppList -PathType Leaf)) {
            Write-Warn2 "没有 $CnAppList，跳过国内软件排除"
        } else {
            $cnCandidates = @(Read-DirectAppListFile -FilePath $CnAppList)
            Add-SplitTunnelAppBatch -Paths $cnCandidates -Label '国内软件'
        }
    }

    # 最终安全不变量复核：主实例必须在列，桥实例绝不在列
    $final = @(Get-ExcludedApps -RequireEnabled)
    if (@($final | Where-Object { $_ -ieq $ExeBridge }).Count -gt 0) {
        & $Mullvad split-tunnel app remove $ExeBridge 2>&1 | Out-Null
        $final = @(Get-ExcludedApps -RequireEnabled)
    }
    if (@($final | Where-Object { $_ -ieq $ExeMain }).Count -eq 0 -or @($final | Where-Object { $_ -ieq $ExeBridge }).Count -gt 0) {
        throw '拆分隧道最终安全复核失败（主实例未排除或桥实例被误排除），停止启动双实例'
    }

    # Mullvad Windows 拆分隧道在 IPv6 关闭时会用 WFP 拒绝被排除 Java 进程的双栈 AF_INET6 套接字（WSAEACCES Permission denied），
    # 导致 Minecraft 皮肤（textures.minecraft.net）、正版验证与联机全部失败。自动为用户级 _JAVA_OPTIONS 补齐 -Djava.net.preferIPv4Stack=true。
    if (-not $NoDirectApps) {
        $hasExcludedJava = @($final | Where-Object { [IO.Path]::GetFileName($_) -imatch '^javaw?\.exe$' }).Count -gt 0
        if ($hasExcludedJava) { Ensure-JavaIpv4Stack }
    }
}

function Ensure-JavaIpv4Stack {
    $flag = '-Djava.net.preferIPv4Stack=true'
    try {
        $cur = [Environment]::GetEnvironmentVariable('_JAVA_OPTIONS', 'User')
        if ([string]::IsNullOrWhiteSpace($cur)) {
            [Environment]::SetEnvironmentVariable('_JAVA_OPTIONS', $flag, 'User')
            Write-Ok "已设置用户环境变量 _JAVA_OPTIONS=$flag（修复 Mullvad 分流下 Minecraft Java 皮肤/联机 Permission denied）"
        } elseif ($cur -notmatch '(?i)(?:^|\s)-Djava\.net\.preferIPv4Stack=') {
            $next = ($cur.Trim() + ' ' + $flag).Trim()
            [Environment]::SetEnvironmentVariable('_JAVA_OPTIONS', $next, 'User')
            Write-Ok "已向用户环境变量 _JAVA_OPTIONS 追加 $flag（修复 Mullvad 分流下 Minecraft Java 皮肤/联机 Permission denied）"
        } else {
            Write-Ok '已确认用户环境变量 _JAVA_OPTIONS 含 IPv4 栈优先参数（Minecraft Java 兼容就绪）'
        }
    } catch {
        Write-Warn2 ('配置 _JAVA_OPTIONS 失败：' + $_.Exception.Message)
    }
}

# 本安装目录下的守夜人进程：同时覆盖 powershell.exe / pwsh.exe，
# 按 -File 后的 Guard.ps1 完整路径匹配（路径含空格也认），不误杀别的安装目录。
# 判断一条命令行是否"真的以 -File 本目录 Guard.ps1 启动"——只是提到这个路径（读文件、-Command 调用）不算
function Test-GuardCommandLine {
    param([string]$CommandLine, [string]$GuardPath)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $false }
    # 只按"宿主参数"解析：先切成 token，遇到 -Command / -EncodedCommand 就判否——
    # 那时候宿主执行的是脚本正文，正文里出现 " -File C:\...\Guard.ps1" 只是字符串内容。
    $tokens = @([regex]::Matches($CommandLine, '"[^"]*"|''[^'']*''|\S+') | ForEach-Object { $_.Value })
    $fileArg = $null
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $tk = $tokens[$i]
        if ($tk -match '^(?i)-(c|co|com|comm|comma|comman|command)$') { return $false }
        if ($tk -match '^(?i)-(e|ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$') { return $false }
        if ($tk -match '^(?i)-f(i(l(e)?)?)?$') {
            if ($i + 1 -ge $tokens.Count) { return $false }
            $fileArg = $tokens[$i + 1]
            $i++
        }
    }
    if ([string]::IsNullOrWhiteSpace($fileArg)) { return $false }
    $arg = $fileArg.Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($arg)) { return $false }
    try { $a = [IO.Path]::GetFullPath($arg).TrimEnd('\') } catch { return $false }
    try { $b = [IO.Path]::GetFullPath($GuardPath).TrimEnd('\') } catch { return $false }
    return ($a -ieq $b)
}
# 计划任务名带目录指纹：两份安装互不接管、互不删除
$_tnh = [Security.Cryptography.MD5]::Create()
$TaskName = 'MullvadSmartGuard-' + ([BitConverter]::ToString($_tnh.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant()))).Replace('-', '').Substring(0, 8))
$_tnh.Dispose()

# 守夜人的身份文件：pid + 进程创建时间 + 安装目录。
# 只认 pid 会在"系统把同一 pid 分给了另一个 powershell"时误杀别人。
function Read-GuardIdentity {
    $p = Join-Path $StateDir 'guard.identity'
    if (-not (Test-Path $p)) { return $null }
    try {
        $j = Get-Content $p -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if (-not $j) { return $null }
        $pidd = 0
        try { $pidd = [int]$j.pid } catch { return $null }
        if ($pidd -le 0) { return $null }
        return [pscustomobject]@{ Id = $pidd; Created = [string]$j.created; Root = [string]$j.root }
    } catch { return $null }
}
# 身份是否对得上：进程在 + 创建时间一致（±2s）+ 进程名是 powershell/pwsh
function Test-GuardIdentityMatch {
    param($Identity)
    if (-not $Identity) { return $false }
    $al = Get-Process -Id $Identity.Id -ErrorAction SilentlyContinue
    if (-not $al) { return $false }
    if (@('powershell', 'pwsh') -notcontains $al.ProcessName.ToLowerInvariant()) { return $false }
    if ($Identity.Created) {
        $want = $null
        try { $want = [datetime]::Parse($Identity.Created, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } catch { $want = $null }
        if (-not $want) { return $false }
        try {
            if ([Math]::Abs(($al.StartTime.ToUniversalTime() - $want.ToUniversalTime()).TotalSeconds) -gt 2) { return $false }
        } catch { return $false }
    } else { return $false }
    # 目录必须一致：把安装目录连同 state\guard.identity 一起复制过去时，
    # pid、创建时间、宿主名三项都能对上，只有 root 能把「不是我的守夜人」分出来。
    if (-not $Identity.Root) { return $false }
    $ir = ($Identity.Root.TrimEnd('\')).ToLowerInvariant()
    $mr = ($Root.TrimEnd('\')).ToLowerInvariant()
    if ($ir -ne $mr) { return $false }
    return $true
}
# 计划任务状态：missing / query-failed / ready / running —— 三态之外不许把查询失败当成"不存在"
function Get-TaskState {
    param([string]$TaskName)
    $o = (& schtasks.exe /query /tn $TaskName /fo LIST 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        if ($o -match 'cannot find|找不到|does not exist') { return 'missing' }
        return 'query-failed'
    }
    if ($o -match 'Running|正在运行') { return 'running' }
    return 'ready'
}
# 从任务 XML 的 Actions/Exec 里取 -File 的真实脚本路径。
# 不再对整段 XML 做子串搜索：描述里出现路径会误判，目录名含 & 时 XML 转义又会让自己的任务匹配失败。
function Get-TaskActionScript {
    param([string]$TaskName)
    $x = (& schtasks.exe /query /tn $TaskName /xml 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { return $null }
    try { [xml]$doc = $x } catch { return $null }
    $acts = @($doc.Task.Actions.Exec)
    if ($acts.Count -eq 0) { return $null }
    $argsText = [string]$acts[0].Arguments
    if (-not $argsText) { return $null }
    $m = [regex]::Match($argsText, '(?i)-File\s+(?:"([^"]+)"|(\S+))')
    if (-not $m.Success) { return $null }
    $p = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
    return $p.Trim().Trim('"')
}
# 归属四态：missing / query-failed / mine / other —— 查不清一律按 other 处理，不删也不覆盖
function Get-TaskOwnership {
    param([string]$TaskName, [string]$GuardPath)
    $st = Get-TaskState -TaskName $TaskName
    if ($st -eq 'missing') { return 'missing' }
    if ($st -eq 'query-failed') { return 'query-failed' }
    $act = Get-TaskActionScript -TaskName $TaskName
    if (-not $act) { return 'query-failed' }
    $a = ($act.TrimEnd('\')).ToLowerInvariant()
    $b = ($GuardPath.TrimEnd('\')).ToLowerInvariant()
    if ($a -eq $b) { return 'mine' }
    return 'other'
}
# 本安装目录的守夜人：宿主 powershell/pwsh + -File 参数精确等于本目录 Guard.ps1
function Get-GuardProcesses {
    $guard = Join-Path $Root 'Guard.ps1'
    $found = New-Object System.Collections.ArrayList
    # 身份文件优先：提权/非提权互相读不到命令行时，靠它认人。
    # 必须核对创建时间——pid 会被系统回收再分配，只比 pid 会误杀别的 powershell。
    $idFirst = Read-GuardIdentity
    if ($idFirst -and $idFirst.Id -ne $PID) {
        if (Test-GuardIdentityMatch -Identity $idFirst) {
            [void]$found.Add([pscustomobject]@{ Id = $idFirst.Id; Name = 'powershell.exe'; FromIdentity = $true })
        } else {
            $script:GuardIdentityStale = $true
        }
    }
    foreach ($nm in @('powershell.exe', 'pwsh.exe')) {
        $procs = $null
        try { $procs = @(Get-CimInstance Win32_Process -Filter ("Name='" + $nm + "'") -ErrorAction Stop) }
        catch { $script:GuardQueryFailed = $true; Write-Warn2 ("查询 $nm 进程失败：" + $_.Exception.Message); continue }
        foreach ($p in $procs) {
            if ($null -eq $p) { continue }
            if ([int]$p.ProcessId -eq $PID) { continue }
            if (Test-GuardCommandLine -CommandLine $p.CommandLine -GuardPath $guard) {
                # 去重：pid 文件那条可能已经把它加进来了
                if (-not (@($found | Where-Object { $_.Id -eq [int]$p.ProcessId }).Count -gt 0)) {
                    [void]$found.Add([pscustomobject]@{ Id = [int]$p.ProcessId; Name = $nm })
                }
            }
        }
    }
    return $found.ToArray()
}
# 兜底强杀前再核对一次：PID 可能已被系统复用，也可能已经不是守夜人
function Test-GuardProcessIdentity {
    param([int]$ProcessId)
    # 身份文件认的守夜人：命令行读不到也照样确认（提权/非提权不对称）。
    # 创建时间对不上 = pid 已被复用，返回 $false，调用方据此跳过强杀。
    $id = Read-GuardIdentity
    if ($id -and $id.Id -eq $ProcessId) {
        if (Test-GuardIdentityMatch -Identity $id) { return $true }
        return $false
    }
    try { $p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $ProcessId) -ErrorAction Stop } catch { return $false }
    if (-not $p) { return $false }
    if (@('powershell.exe', 'pwsh.exe') -notcontains ([string]$p.Name).ToLowerInvariant()) { return $false }
    return (Test-GuardCommandLine -CommandLine $p.CommandLine -GuardPath (Join-Path $Root 'Guard.ps1'))
}
# 传给子进程的每个参数单独加引号（Start-Process -ArgumentList 拼串时不会自动加，路径带空格会被拆开）
function Quote-Arg([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return '""' }
    if ($s -match '\s') { return ('"' + $s + '"') }
    return $s
}
# 同一安装目录的启动/停止/自愈互斥：同一登录会话内提权与非提权共享同一个命名内核对象
function Enter-InstallLock {
    param([int]$TimeoutSec = 60)
    $m = New-Object System.Threading.Mutex($false, $LockName)
    $ok = $false
    try { $ok = $m.WaitOne([TimeSpan]::FromSeconds($TimeoutSec)) }
    catch [System.Threading.AbandonedMutexException] { $ok = $true }
    catch { $ok = $false }
    if (-not $ok) { try { $m.Dispose() } catch { }; return $null }
    return $m
}
function Exit-InstallLock($m) {
    if ($null -eq $m) { return }
    try { $m.ReleaseMutex() } catch { }
    try { $m.Dispose() } catch { }
}
# 内核归属：只认"可执行文件完整路径 = 本目录 core 下那两个 exe"的进程。
# 别的安装目录、用户自己开的 mihomo 一律不碰——否则在 B 目录 -Stop 会打断 A 目录正在服务的链路。
function Get-KernelProcesses {
    param([switch]$IncludeForeign)
    $mine = New-Object System.Collections.ArrayList
    $other = New-Object System.Collections.ArrayList
    foreach ($n in @('mihomo', 'mihomo-bridge')) {
        foreach ($p in @(Get-Process $n -ErrorAction SilentlyContinue)) {
            $path = $null
            try { $path = $p.Path } catch { $path = $null }
            if ($path -and (($path -ieq $ExeMain) -or ($path -ieq $ExeBridge))) { [void]$mine.Add($p) }
            else { [void]$other.Add([pscustomobject]@{ Proc = $p; Path = $path }) }
        }
    }
    if ($IncludeForeign) { return [pscustomobject]@{ Mine = $mine.ToArray(); Other = $other.ToArray() } }
    return $mine.ToArray()
}
# 用 WMI 派生进程：父进程是 WmiPrvSE，启动它的控制台/窗口关掉也不会把子进程带走
function Start-Detached([string]$CmdLine) {
    try {
        $startup = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0 } -ErrorAction Stop
        $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = $CmdLine
            ProcessStartupInformation = $startup
        } -ErrorAction Stop
        return [int]$r.ReturnValue
    } catch { return -1 }
}
function Stop-ProxyPair {
    $all = Get-KernelProcesses -IncludeForeign
    foreach ($p in $all.Mine) {
        $n = $p.ProcessName
        try { $p.Kill(); Write-Ok "已结束 $n (pid $($p.Id))" }
        catch { Write-Warn2 ("结束 $n (pid $($p.Id)) 失败：" + $_.Exception.Message) }
    }
    if ($all.Other.Count -gt 0) {
        $desc = ($all.Other | ForEach-Object { $_.Proc.ProcessName + '(' + $_.Proc.Id + ')' }) -join ', '
        Write-Warn2 ("另有不属于本目录的内核在跑，未处理：" + $desc)
    }
    Start-Sleep -Milliseconds 500
}
# 停止标记（正式 + 旧名）
function Test-StopRequested {
    foreach ($mk in @('guard.stop', 'watch.stop')) {
        if (Test-Path (Join-Path $StateDir $mk)) { return $mk }
    }
    return $null
}

function Start-ProxyPair {
    if (-not (Test-Path $ExeMain))   { Write-Err2 "缺 $ExeMain";   return $false }
    if (-not (Test-Path $ExeBridge)) { Write-Err2 "缺 $ExeBridge（把 mihomo.exe 复制一份改名即可）"; return $false }
    if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
    if (-not (Test-Path $BridgeData)) { New-Item -ItemType Directory -Path $BridgeData -Force | Out-Null }

    # 语法预检
    $t = (& $ExeMain -d $Core -f $CfgMain -t 2>&1 | Out-String)
    if ($t -notmatch 'test is successful') { Write-Err2 "主配置校验失败：$($t.Trim())"; return $false }
    $t = (& $ExeBridge -d $BridgeData -f $CfgBridge -t 2>&1 | Out-String)
    if ($t -notmatch 'test is successful') { Write-Err2 "桥配置校验失败：$($t.Trim())"; return $false }
    Write-Ok '两份配置语法通过'

    Stop-ProxyPair
    foreach ($cp in @(@{ Port = $BridgePort; Who = '桥实例' }, @{ Port = $MainPort; Who = '主实例' })) {
        if (Test-TcpPort $cp.Port) {
            Write-Err2 ("端口 " + $cp.Port + " 已被别的程序占用（" + $cp.Who + " 起不来）；多半是另一份安装或别的代理客户端，先关掉它")
            return $false
        }
    }

    Start-Process -FilePath $ExeBridge -ArgumentList ('-d ' + (Quote-Arg $BridgeData) + ' -f ' + (Quote-Arg $CfgBridge)) -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $LogDir 'bridge.out.log') -RedirectStandardError (Join-Path $LogDir 'bridge.err.log') | Out-Null
    $okA = $false
    for ($i = 0; $i -lt 20; $i++) { if (Test-TcpPort $BridgePort) { $okA = $true; break }; Start-Sleep -Milliseconds 300 }
    if ($okA) { Write-Ok "桥实例 A 监听 $BridgePort" } else { Write-Err2 '桥实例 A 没起来（看 logs\bridge.err.log）'; return $false }

    Start-Process -FilePath $ExeMain -ArgumentList ('-d ' + (Quote-Arg $Core) + ' -f ' + (Quote-Arg $CfgMain)) -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $LogDir 'main.out.log') -RedirectStandardError (Join-Path $LogDir 'main.err.log') | Out-Null
    $okB = $false
    for ($i = 0; $i -lt 30; $i++) { if (Test-TcpPort $MainPort) { $okB = $true; break }; Start-Sleep -Milliseconds 300 }
    if ($okB) { Write-Ok "主实例 B 监听 $MainPort" }
    else {
        Write-Err2 '主实例 B 没起来（看 logs\main.err.log）-> 清理已启动的桥实例，避免孤立桥进程'
        Stop-ProxyPair
        return $false
    }

    return $true
}

# 接管前快照：三个值各自记下"存不存在 + 原值"，停止时只在没被第三方改写的情况下还原
function Save-ProxySnapshot {
    param([string]$Key)
    if (Test-Path $ProxyBackup) { return }
    $cur = Get-ItemProperty -Path $Key -ErrorAction SilentlyContinue
    $srv = $null; $ovr = $null; $ena = $null
    if ($null -ne $cur) {
        if ($null -ne $cur.PSObject.Properties['ProxyServer'])   { $srv = $cur.ProxyServer }
        if ($null -ne $cur.PSObject.Properties['ProxyOverride']) { $ovr = $cur.ProxyOverride }
        if ($null -ne $cur.PSObject.Properties['ProxyEnable'])   { $ena = $cur.ProxyEnable }
    }
    # 不能因为"接管前正好就是 7890"就跳过快照：ProxyOverride 也会被我们覆盖，必须留底
    if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    $snap = [ordered]@{
        EnablePresent   = ($null -ne $ena); Enable   = $ena
        ServerPresent   = ($null -ne $srv); Server   = $srv
        OverridePresent = ($null -ne $ovr); Override = $ovr
        WroteServer     = $ProxyAddr
        WroteOverride   = $ProxyOverrideValue
        SavedAt = (Get-Date).ToString('o')
    }
    ($snap | ConvertTo-Json) | Set-Content -Path $ProxyBackup -Encoding UTF8
    Write-Host ("  已记录接管前代理：Enable=" + $ena + "  Server=" + $srv + "  Override=" + $ovr) -ForegroundColor DarkGray
}
function Restore-ProxySnapshot {
    param([string]$Key)
    if (-not (Test-Path $ProxyBackup)) {
        Set-ItemProperty -Path $Key -Name ProxyEnable -Value 0 -Type DWord
        Write-Ok '系统代理已关闭（没有接管前快照）'
        return
    }
    $s = $null
    try { $s = Get-Content -Path $ProxyBackup -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $s = $null }
    if ($null -eq $s) {
        Set-ItemProperty -Path $Key -Name ProxyEnable -Value 0 -Type DWord
        Write-Warn2 '快照读不出来，只关代理开关'
        Remove-Item $ProxyBackup -Force -ErrorAction SilentlyContinue
        return
    }
    $cur = Get-ItemProperty -Path $Key -ErrorAction SilentlyContinue
    $curSrv = $null; $curOvr = $null
    if ($null -ne $cur) {
        if ($null -ne $cur.PSObject.Properties['ProxyServer'])   { $curSrv = $cur.ProxyServer }
        if ($null -ne $cur.PSObject.Properties['ProxyOverride']) { $curOvr = $cur.ProxyOverride }
    }
    # 只有"当前值还是我们写进去的那个"才允许还原；被第三方改过/清空的字段一律不动
    $srvMine = ($null -ne $curSrv) -and ([string]$curSrv -ieq [string]$s.WroteServer)
    $ovrMine = ($null -ne $curOvr) -and ([string]$curOvr -ieq [string]$s.WroteOverride)
    if ($srvMine) {
        if ($s.ServerPresent) { Set-ItemProperty -Path $Key -Name ProxyServer -Value ([string]$s.Server) -Type String }
        else                  { Remove-ItemProperty -Path $Key -Name ProxyServer -ErrorAction SilentlyContinue }
    } else {
        Write-Warn2 ("接管期间 ProxyServer 被改过（现在 " + $curSrv + "），保留它的值")
    }
    if ($ovrMine) {
        if ($s.OverridePresent) { Set-ItemProperty -Path $Key -Name ProxyOverride -Value ([string]$s.Override) -Type String }
        else                    { Remove-ItemProperty -Path $Key -Name ProxyOverride -ErrorAction SilentlyContinue }
    } else {
        Write-Warn2 '接管期间 ProxyOverride 被改过，保留它的值'
    }
    # 代理值还原成接管前的写法，但开关一律置 0：接管前那个代理进程多半已经不在，
    # 留着 Enable=1 指向死端口会直接把整机网络打断（这正是 v1 的病根）。
    if ($s.EnablePresent -and [int]$s.Enable -eq 1) {
        Write-Host '  接管前系统代理是开着的；停止后统一置为关，避免指向已退出的端口。要恢复请手动再开。' -ForegroundColor DarkGray
    }
    Set-ItemProperty -Path $Key -Name ProxyEnable -Value 0 -Type DWord
    Remove-Item $ProxyBackup -Force -ErrorAction SilentlyContinue
    Write-Ok ("系统代理已还原到接管前：Server=" + $s.Server + "（Enable 置 0）")
}
function Set-SystemProxy {
    param([bool]$On)
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    if ($On) {
        Save-ProxySnapshot -Key $key
        Set-ItemProperty -Path $key -Name ProxyEnable   -Value 1 -Type DWord
        Set-ItemProperty -Path $key -Name ProxyServer   -Value $ProxyAddr -Type String
        Set-ItemProperty -Path $key -Name ProxyOverride -Value $ProxyOverrideValue -Type String
        Write-Ok "系统代理 -> $ProxyAddr"
    } else {
        Restore-ProxySnapshot -Key $key
    }
    try {
        # 仅在内存中声明 WinINet 通知接口，无需编译器或临时文件。
        if (-not $script:WinInetType) {
            $asm = [AppDomain]::CurrentDomain.DefineDynamicAssembly([Reflection.AssemblyName]::new('ProxyNotify'), 'Run')
            $type = $asm.DefineDynamicModule('ProxyNotify').DefineType('WinInet.Native', 'Public, Abstract, Sealed')
            $method = $type.DefinePInvokeMethod('InternetSetOptionW', 'wininet.dll', 'Public, Static, PinvokeImpl',
                'Standard', [bool], [type[]]@([IntPtr], [int], [IntPtr], [int]), 'Winapi', 'Unicode')
            $method.SetImplementationFlags($method.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
            $script:WinInetType = $type.CreateType()
        }
        $script:WinInetType::InternetSetOptionW([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
        $script:WinInetType::InternetSetOptionW([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
    } catch { }
}

function Get-DnsTargets {
    param([string]$Alias)
    if ($Alias) {
        $ipc = Get-NetIPConfiguration -InterfaceAlias $Alias -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ipc) { return @($ipc) }
        return @()
    }
    # 默认路由可能落在隧道上（度量 1），必须按"非隧道网卡"重新挑一张物理网卡
    $rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
          Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
          Sort-Object RouteMetric, InterfaceMetric |
          Where-Object {
              $a = $_.InterfaceAlias
              if (-not $a) { try { $a = (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue).Name } catch { } }
              $a -ne 'Mullvad' -and $a -ne 'Tailscale'
          } | Select-Object -First 1
    $list = @()
    if ($rt) {
        $list += @(Get-NetIPConfiguration -InterfaceIndex $rt.InterfaceIndex -ErrorAction SilentlyContinue)
    }
    # 隧道网卡的 10.64.0.1 度量更小，会压过物理网卡；必须一并改成本地解析器，否则国内域名被解析到海外
    $tun = Get-NetIPConfiguration -InterfaceAlias 'Mullvad' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($tun) { $list += $tun }
    $list
}

# 解析可用性：给定 Server 时直接问该服务器；不给 Server 时走系统解析器（验证接管是否真的生效）
function Test-Resolver {
    param([string]$Name = 'www.4399.com', [string]$Server)
    for ($try = 1; $try -le 6; $try++) {
        try {
            if ($Server) { $r = Resolve-DnsName -Name $Name -Server $Server -DnsOnly -Type A -QuickTimeout -ErrorAction SilentlyContinue }
            else { $r = Resolve-DnsName -Name $Name -DnsOnly -Type A -QuickTimeout -ErrorAction SilentlyContinue }
            if (@($r | Where-Object { $_.IPAddress }).Count -gt 0) { return $true }
        } catch { }
        if ($try -lt 6) { Start-Sleep -Seconds 1 }
    }
    return $false
}

# 按 Guid -> Alias -> Index 的安全顺序定位备份网卡：
# 优先 Guid（网卡唯一标识，不受索引复用影响），其次 Alias，最后才是 InterfaceIndex——
# 且仅当 Alias 非空时要求名字一致，避免索引被别的网卡复用时把 10.64.0.1 写到错误网卡。
function Resolve-BackupAdapter {
    param($e)
    $alias = [string](@($e.Alias) | Where-Object { $_ } | Select-Object -First 1)
    $guid  = [string](@($e.Guid)  | Where-Object { $_ } | Select-Object -First 1)
    $idx   = 0
    if ($e.Index) { $idx = [int]$e.Index }
    # 枚举失败应保留备份，不能误判为 Mullvad 网卡已消失。
    $ad = $null
    $adapters = @(Get-NetAdapter -ErrorAction Stop)
    if ($guid) {
        $ad = $adapters | Where-Object { $_.InterfaceGuid -ieq $guid } | Select-Object -First 1
    }
    if (-not $ad -and $alias) { $ad = $adapters | Where-Object { $_.Name -ieq $alias } | Select-Object -First 1 }
    if (-not $ad -and -not $alias -and $idx -gt 0) {
        $ad = $adapters | Where-Object { $_.InterfaceIndex -eq $idx } | Select-Object -First 1
    }
    if (-not $ad) { return $null }
    return [pscustomobject]@{ Adapter = $ad; Index = [int]$ad.InterfaceIndex; Alias = [string]$ad.Name }
}

function Get-AdaptersWithLoopbackDns {
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.ServerAddresses -contains '127.0.0.1' })
    Get-NetAdapter -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Up' -and $dns.InterfaceIndex -contains $_.InterfaceIndex
    }
}

function Set-SystemDns {
    param([bool]$On, [string]$Alias, [switch]$KeepBackup, [object[]]$SweepAdapters)
    if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    $probe = 'www.4399.com'

    if ($On) {
        # 内核刚起来时解析器可能还没就绪：用秒表封顶 20 秒，循环内单发 DNS 查询，失败等 1 秒再试
        $ready = $false
        $dnsTimer = [Diagnostics.Stopwatch]::StartNew()
        while ($dnsTimer.Elapsed.TotalSeconds -lt 20) {
            try {
                $r = Resolve-DnsName -Name $probe -Server '127.0.0.1' -DnsOnly -Type A -QuickTimeout -ErrorAction Stop
                if (@($r | Where-Object { $_.IPAddress }).Count -gt 0) { $ready = $true; break }
            } catch { }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) {
            Write-Err2 "本地解析器 127.0.0.1:53 在 20 秒内答不出 $probe -> 跳过 DNS 接管（保持原状，避免整机断网）"
            return $false
        }
        $ifaces = @(Get-DnsTargets -Alias $Alias)
        if ($ifaces.Count -eq 0) { Write-Warn2 '没找到承载默认路由的网卡 -> 跳过 DNS 接管'; return $false }
        # 备份：按注册表 IPv4 NameServer 判定自动/手动（成功读到且为空=auto）；已有备份只追加新纳入接管的网卡
        $backup = @()
        if (Test-Path $DnsBackup) {
            try {
                $parsed = ConvertFrom-Json -InputObject (Get-Content $DnsBackup -Raw -Encoding UTF8)
                $backup = @($parsed)
                # 旧备份也要清理历史接管地址。
                foreach ($entry in $backup) {
                    if ($entry.DNS -contains '127.0.0.1') {
                        $entry.DNS = @($entry.DNS | Where-Object { $_ -and $_ -ne '127.0.0.1' })
                        if ($entry.DNS.Count -eq 0) {
                            $entry | Add-Member -NotePropertyName Mode -NotePropertyValue 'auto' -Force
                        }
                    }
                }
            } catch { $backup = @() }
        }
        foreach ($i in $ifaces) {
            $ad = Get-NetAdapter -InterfaceIndex $i.InterfaceIndex -ErrorAction SilentlyContinue
            $guid = if ($ad) { [string]$ad.InterfaceGuid } else { '' }
            $dup = $false
            foreach ($existing in $backup) {
                if ($guid -and $existing.Guid -and ([string]$existing.Guid -ieq $guid)) {
                    $existing.Index = [int]$i.InterfaceIndex
                    $existing.Alias = [string]$i.InterfaceAlias
                    $dup = $true; break
                }
                if ([int]$existing.Index -eq [int]$i.InterfaceIndex -and [string]$existing.Alias -ieq [string]$i.InterfaceAlias) {
                    if ($guid -and -not $existing.Guid) { $existing | Add-Member -NotePropertyName Guid -NotePropertyValue $guid -Force }
                    $dup = $true; break
                }
            }
            if ($dup) { continue }
            $reg = Read-NsReg -Index ([int]$i.InterfaceIndex)
            $mode = 'manual'; $orig = @()
            if ($reg.Read) {
                if ([string]::IsNullOrWhiteSpace($reg.Value)) { $mode = 'auto'; $orig = @() }
                else {
                    $mode = 'manual'
                    $orig = @(([string]$reg.Value -split '[,\s;]+') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                }
            } else {
                Write-Warn2 ("DNS " + $i.InterfaceAlias + " 注册表读取失败 -> 按当前地址快照（manual）")
                $orig = @((Get-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            }
            $orig = @($orig | Where-Object { $_ -and $_ -ne '127.0.0.1' })
            if ($orig.Count -eq 0) { $mode = 'auto' }
            $backup += [pscustomobject]@{ Alias = $i.InterfaceAlias; Index = $i.InterfaceIndex; Guid = $guid; Mode = $mode; DNS = $orig }
        }
        try {
            $backup | ConvertTo-Json -Depth 5 -ErrorAction Stop | Set-Content -Path $DnsBackup -Encoding UTF8 -ErrorAction Stop
        } catch { Write-Err2 ('DNS 备份写入失败，跳过接管：' + $_.Exception.Message); return $false }
        foreach ($i in $ifaces) {
            try {
                Set-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -ServerAddresses @('127.0.0.1') -ErrorAction Stop
                Write-Ok "DNS $($i.InterfaceAlias) -> 127.0.0.1（mihomo 按 cn/!cn 分流解析）"
            } catch { Write-Warn2 "DNS $($i.InterfaceAlias) 设置失败（需要管理员权限）：$($_.Exception.Message)" }
        }
        ipconfig /flushdns | Out-Null
        Start-Sleep -Milliseconds 800
        # 逐张目标网卡严格校验：每一张都必须恰好是 127.0.0.1，任何一张没生效就回滚
        $dnsAllApplied = $true
        foreach ($i in $ifaces) {
            $cur = @((Get-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            if (-not ($cur.Count -eq 1 -and $cur[0] -eq '127.0.0.1')) {
                $dnsAllApplied = $false
                Write-Err2 ("DNS 未真正写入 $($i.InterfaceAlias)（当前：" + ($cur -join ',') + "）")
            }
        }
        if (-not $dnsAllApplied) {
            Write-Err2 '有网卡 DNS 未生效 -> 回滚 DNS 并视为接管失败'
            Set-SystemDns -On $false -Alias $Alias | Out-Null
            return $false
        }
        if (Test-Resolver -Name $probe) {
            Write-Ok "系统解析自检通过（不指定服务器，$probe 有 A 记录）"
            return $true
        }
        Write-Err2 "接管后系统解析仍失败 -> 回滚 DNS"
        Set-SystemDns -On $false -Alias $Alias | Out-Null
        return $false
    }

    $b = @()
    if (Test-Path $DnsBackup) {
        $json = Get-Content -LiteralPath $DnsBackup -Raw -Encoding UTF8 -ErrorAction Stop
        $parsed = ConvertFrom-Json -InputObject $json -ErrorAction Stop
        if ($null -eq $parsed) { throw 'DNS 备份为空，保留原文件' }
        $b = @($parsed)
    }
    # 断开后新出现或没有备份的回环依赖：只去掉接管地址，保留其他静态 DNS。
    foreach ($ad in $SweepAdapters) {
        if ($b.Guid -contains [string]$ad.InterfaceGuid -or $b.Alias -contains $ad.Name) { continue }
        $reg = Read-NsReg -Index $ad.InterfaceIndex
        if (-not $reg.Read) { Write-Warn2 ("DNS " + $ad.Name + " 无法读取原配置，跳过清扫"); continue }
        $orig = @($reg.Value -split '[,\s;]+' | Where-Object { $_ -and $_ -ne '127.0.0.1' })
        $mode = if ($orig.Count) { 'manual' } else { 'auto' }
        $b += [pscustomobject]@{ Alias = $ad.Name; Index = $ad.InterfaceIndex; Guid = [string]$ad.InterfaceGuid; Mode = $mode; DNS = $orig }
    }
    if (-not $b.Count) { return $true }

    $written = @{}
    foreach ($e in $b) {
        try {
            $res = Resolve-BackupAdapter -e $e
            if (-not $res) { continue }  # 收尾时重新定位后再决定是否保留备份
            $orig = @($e.DNS | Where-Object { $_ -and $_ -ne '127.0.0.1' })
            if ($e.Mode -eq 'auto' -or $orig.Count -eq 0) {
                Set-DnsClientServerAddress -InterfaceIndex $res.Index -ResetServerAddresses -ErrorAction Stop
            } else {
                Set-DnsClientServerAddress -InterfaceIndex $res.Index -ServerAddresses $orig -ErrorAction Stop
            }
            $written[$e] = $res.Index
        } catch { Write-Warn2 ("DNS " + $e.Alias + " 写回失败，收尾时重试：" + $_.Exception.Message) }
    }
    Start-Sleep -Milliseconds 500

    # 收尾逐项核对实际地址和 NameServer，失败项单独留存。
    $pending = @()
    $allOk = $true
    foreach ($e in $b) {
        try {
            $res = Resolve-BackupAdapter -e $e
            if (-not $res) {
                if ($e.Alias -contains 'Mullvad') {
                    Write-Host '  Mullvad 虚拟网卡已消失，跳过 DNS 还原' -ForegroundColor DarkGray
                } else {
                    $pending += $e
                    Write-Warn2 ("网卡暂时缺失，保留 DNS 备份：" + $e.Alias)
                }
                continue
            }
            $idx = $res.Index
            $alias = $res.Alias
            $orig = @($e.DNS | Where-Object { $_ -and $_ -ne '127.0.0.1' })
            $auto = $e.Mode -eq 'auto' -or $orig.Count -eq 0
            $cur = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)
            $reg = Read-NsReg -Index $idx
            $want = if ($auto) { '' } else { $orig -join ',' }
            if (($cur -contains '127.0.0.1') -or $written[$e] -ne $idx -or
                ($auto -and $reg.Read -and -not [string]::IsNullOrWhiteSpace($reg.Value))) {
                if (-not $auto) {
                    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $orig -ErrorAction Stop
                } elseif ($alias -ieq 'Mullvad') {
                    $want = '10.64.0.1'
                    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @($want) -ErrorAction Stop
                } else {
                    $nl = (& netsh.exe interface ip set dns ('name="' + $alias + '"') source=dhcp 2>&1 | Out-String)
                    if ($LASTEXITCODE -ne 0) { throw ('netsh 退回 DHCP 失败 rc=' + $LASTEXITCODE + '：' + $nl.Trim()) }
                }
                Start-Sleep -Milliseconds 400
                $cur = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)
                $reg = Read-NsReg -Index $idx
            }
            if ($cur -contains '127.0.0.1') { throw '读回仍含 127.0.0.1' }
            if (-not $reg.Read) { throw '注册表 NameServer 读取失败' }
            $actual = (@($reg.Value -split '[,\s;]+' | Where-Object { $_ }) -join ',')
            if ($actual -ne $want) { throw ("NameServer 读回不一致：" + $actual) }
            Write-Ok ("DNS " + $alias + " 已还原（" + ($cur -join ',') + "）")
        } catch {
            $pending += $e
            $allOk = $false
            Write-Warn2 ("DNS " + $e.Alias + " 还原未确认，保留备份：" + $_.Exception.Message)
        }
    }
    ipconfig /flushdns | Out-Null
    # 完整退出首轮保留原快照，防止 Mullvad 断开时重写已还原的手动 DNS。
    if (-not $KeepBackup) {
        if ($pending.Count) {
            ConvertTo-Json -InputObject $pending -Depth 5 -ErrorAction Stop |
                Set-Content -LiteralPath $DnsBackup -Encoding UTF8 -ErrorAction Stop
        } elseif (Test-Path $DnsBackup) {
            Remove-Item -LiteralPath $DnsBackup -Force -ErrorAction Stop
            Write-Ok 'DNS 备份已清理'
        }
    }
    return $allOk
}

# 读网卡注册表 IPv4 NameServer：区分"读成功且为空"与"读失败"
function Read-NsReg([int]$Index) {
    $ad = Get-NetAdapter -InterfaceIndex $Index -ErrorAction SilentlyContinue
    if (-not $ad) { return [pscustomobject]@{ Read = $false; Value = '' } }
    try {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $ad.InterfaceGuid
        $v = (Get-ItemProperty -Path $p -Name NameServer -ErrorAction Stop).NameServer
        return [pscustomobject]@{ Read = $true; Value = [string]$v }
    } catch { return [pscustomobject]@{ Read = $false; Value = '' } }
}

function New-ProxyHttpClient {
    param([string]$Address, [int]$TimeoutSec, [switch]$ExitCheck)
    [void][Reflection.Assembly]::Load('System.Net.Http, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
    $h = New-Object System.Net.Http.HttpClientHandler
    $h.Proxy = New-Object System.Net.WebProxy("http://$Address", $false)
    $h.UseProxy = $true
    if ($ExitCheck) {
        $h.AllowAutoRedirect = $false
        $h.MaxConnectionsPerServer = 5
    }
    $c = New-Object System.Net.Http.HttpClient($h)
    $c.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    return $c
}

function Get-ProxyHttp {
    param([string]$Url, [int]$TimeoutSec = 20, [string]$Address = $ProxyAddr, [switch]$ExitCheck)
    $c = New-ProxyHttpClient -Address $Address -TimeoutSec $TimeoutSec -ExitCheck:$ExitCheck
    $r = $null
    try {
        $r = $c.GetAsync($Url).GetAwaiter().GetResult()
        $body = $r.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        return @{ Code = [int]$r.StatusCode; Body = $body }
    } finally {
        if ($r) { $r.Dispose() }
        $c.Dispose()
    }
}

# 出口判定：只看 HTTP 状态码 + 顶层 mullvad_exit_ip 的布尔值，不再靠正文正则
function Get-ExitVerdict {
    param([int]$Code, [string]$Body)
    if ($Code -lt 200 -or $Code -ge 300) { return @{ Verdict = 'unknown'; Reason = ('HTTP ' + $Code) } }
    if (-not $Body.TrimStart().StartsWith('{')) { return @{ Verdict = 'unknown'; Reason = 'JSON 顶层不是对象' } }
    try { $j = $Body | ConvertFrom-Json -ErrorAction Stop }
    catch { return @{ Verdict = 'unknown'; Reason = '返回体不是合法 JSON' } }
    if ($null -eq $j) { return @{ Verdict = 'unknown'; Reason = '返回体是 JSON null' } }
    if ($j -is [array]) { return @{ Verdict = 'unknown'; Reason = '返回体是 JSON 数组，顶层不是对象' } }
    if (@($j.PSObject.Properties.Name) -notcontains 'mullvad_exit_ip') { return @{ Verdict = 'unknown'; Reason = '缺少顶层字段 mullvad_exit_ip' } }
    $v = $j.mullvad_exit_ip
    if ($null -eq $v) { return @{ Verdict = 'unknown'; Reason = 'mullvad_exit_ip 为 null' } }
    if (-not ($v -is [bool])) { return @{ Verdict = 'unknown'; Reason = ('mullvad_exit_ip 不是布尔值，而是 ' + $v.GetType().Name) } }
    if ($j.mullvad_exit_ip -eq $true) { return @{ Verdict = 'mullvad'; Ip = $j.ip; Country = $j.country; City = $j.city; Relay = $j.mullvad_exit_ip_hostname } }
    return @{ Verdict = 'not-mullvad'; Ip = $j.ip }
}
function Test-ExitConcurrency([string]$Url) {
    $client = $null
    $leaked = $false
    try {
        $client = New-ProxyHttpClient -Address $ProxyAddr -TimeoutSec 10 -ExitCheck
        $pending = [Collections.Generic.List[Threading.Tasks.Task]]::new()
        $timers = @{}
        $times = @()
        $success = 0
        for ($i = 0; $i -lt 5; $i++) {
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $task = $client.GetStringAsync($Url)
            $timers[$task.Id] = $timer
            $pending.Add($task)
        }
        # 按完成顺序计时，避免慢请求抬高其他样本的耗时。失败也计入统计。
        while ($pending.Count -gt 0) {
            $index = [Threading.Tasks.Task]::WaitAny($pending.ToArray())
            $task = $pending[$index]
            $times += $timers[$task.Id].Elapsed.TotalSeconds
            $pending.RemoveAt($index)
            try {
                $body = $task.GetAwaiter().GetResult()
                $d = Get-ExitVerdict -Code 200 -Body $body  # GetStringAsync 仅在 2xx 时返回
                if ($d.Verdict -eq 'mullvad') { $success++ }
                elseif ($d.Verdict -eq 'not-mullvad') { $leaked = $true; Write-Err2 "并发探测发现非 Mullvad 出口 $($d.Ip)" }
            } catch { Write-Warn2 ("并发请求失败：" + $_.Exception.GetBaseException().Message) }
        }
        $times = @($times | Sort-Object)
        $summary = "主实例 5 并发：成功 $success/5，最大 {0:N2}s，中位 {1:N2}s" -f $times[4], $times[2]
        if ($success -lt 5 -or $times[4] -gt 5) { Write-Warn2 $summary }
        else { Write-Ok $summary }
    } catch { Write-Warn2 ("并发自检未完成：" + $_.Exception.Message) }
    finally { if ($client) { $client.Dispose() } }
    return (-not $leaked)
}

function Test-Exits {
    Write-Head '出口自检'
    $url = 'https://am.i.mullvad.net/json'
    $allMullvad = $true
    foreach ($address in @("127.0.0.1:$BridgePort", $ProxyAddr)) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $r = Get-ProxyHttp -Url $url -Address $address -TimeoutSec 10 -ExitCheck
            $sw.Stop()
            $d = Get-ExitVerdict -Code $r.Code -Body $r.Body
            if ($d.Verdict -eq 'mullvad') {
                Write-Ok ("$address Mullvad 出口 ip=$($d.Ip) $($d.Country) $($d.City) relay=$($d.Relay) {0:N2}s" -f $sw.Elapsed.TotalSeconds)
            } elseif ($d.Verdict -eq 'not-mullvad') {
                $allMullvad = $false
                Write-Err2 "$address 检测到非 Mullvad 出口，mullvad_exit_ip=false，实际出口 $($d.Ip)"
            } else { Write-Warn2 "$address 出口无法判定，$($d.Reason)" }
        } catch { Write-Err2 "$address 出口请求失败，$($_.Exception.Message)" }
    }

    foreach ($u in @('https://www.baidu.com', 'https://www.qq.com', 'https://www.taobao.com', 'https://www.bilibili.com', 'https://www.jd.com')) {
        $s2 = [Diagnostics.Stopwatch]::StartNew()
        try {
            $r = Get-ProxyHttp -Url $u -TimeoutSec 20
            $s2.Stop()
            if ($r.Code -eq 200) { Write-Ok ("国内：{0,-30} {1}  {2:N2}s" -f $u, $r.Code, $s2.Elapsed.TotalSeconds) }
            else { Write-Warn2 ("国内：{0,-30} {1}  {2:N2}s" -f $u, $r.Code, $s2.Elapsed.TotalSeconds) }
        } catch {
            $s2.Stop()
            Write-Err2 ("国内：{0,-30} ERR {1:N2}s {2}" -f $u, $s2.Elapsed.TotalSeconds, $_.Exception.Message)
        }
    }
    # 境外/Codex 业务可达性与延迟自检：只看是否收到 HTTP 状态码，绝不据此把 $allMullvad 置否
    foreach ($biz in @(
        @{ Url = 'https://www.google.com/generate_204';          Label = '境外中性' },
        @{ Url = 'https://chatgpt.com/backend-api/codex/models'; Label = 'Codex 模型' },
        @{ Url = 'https://api.openai.com/v1/models';             Label = 'OpenAI API' }
    )) {
        $c = $null
        $r = $null
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $c = New-ProxyHttpClient -Address $ProxyAddr -TimeoutSec 8 -ExitCheck
            $r = $c.GetAsync($biz.Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            $sw.Stop()
            $code = [int]$r.StatusCode
            $line = "境外/Codex：{0}  HTTP {1}  {2:N2}s" -f $biz.Label, $code, $sw.Elapsed.TotalSeconds
            if ($sw.Elapsed.TotalSeconds -le 4.0) { Write-Ok $line }
            else { Write-Warn2 ($line + '  -- 当前 Mullvad 中继较慢，建议 mullvad reconnect 换节点') }
        } catch {
            $sw.Stop()
            $baseMsg = $_.Exception.GetBaseException().Message
            Write-Warn2 ("境外/Codex：{0}  {1:N2}s  {2}  -- 当前中继到该端点异常，守夜人将在后台继续监测并自动换节点" -f $biz.Label, $sw.Elapsed.TotalSeconds, $baseMsg)
        } finally {
            if ($r) { $r.Dispose() }
            if ($c) { $c.Dispose() }
        }
    }
    if (-not (Test-ExitConcurrency -Url $url)) { $allMullvad = $false }
    return $allMullvad
}

function Test-Dns {
    Write-Head 'DNS 自检（127.0.0.1:53）'
    foreach ($d in @('www.baidu.com', 'www.qq.com', 'www.google.com', 'github.com')) {
        try {
            $ip = (Resolve-DnsName $d -Server 127.0.0.1 -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.IPAddress }).IPAddress
            if ($ip) { Write-Ok ("  {0,-16} -> {1}" -f $d, (($ip | Select-Object -First 3) -join ',')) }
            else { Write-Warn2 ("  {0,-16} -> 无 A 记录" -f $d) }
        } catch { Write-Warn2 ("  {0,-16} -> 解析失败" -f $d) }
    }
}

function Show-Status {
    Write-Head 'Mullvad'
    Write-Host '  ' ((& $Mullvad status 2>&1 | Out-String).Trim())

    Write-Head '拆分隧道排除名单'
    $ex = Get-ExcludedApps
    Write-Host "  共 $($ex.Count) 项"
    $hasMain   = @($ex | Where-Object { $_ -ieq $ExeMain }).Count -gt 0
    $hasBridge = @($ex | Where-Object { $_ -ieq $ExeBridge }).Count -gt 0
    if ($hasMain)   { Write-Ok '主实例已排除（DIRECT = 物理网卡）' } else { Write-Warn2 '主实例未排除 -> 国内流量会跑到 VPN 里' }
    if ($hasBridge) { Write-Err2 '桥实例被排除了 -> 够不到 10.64.0.1' } else { Write-Ok '桥实例未排除（正确）' }

    Write-Head '进程/端口'
    foreach ($n in @('mihomo', 'mihomo-bridge')) {
        $p = @(Get-Process $n -ErrorAction SilentlyContinue)
        if ($p.Count -gt 0) { Write-Ok "$n 运行中 (pid $(($p | ForEach-Object { $_.Id }) -join ','))" } else { Write-Warn2 "$n 未运行" }
    }
    if (Test-TcpPort $BridgePort) { Write-Ok "127.0.0.1:$BridgePort 可连" } else { Write-Warn2 "127.0.0.1:$BridgePort 不可连" }
    if (Test-TcpPort $MainPort)   { Write-Ok "127.0.0.1:$MainPort 可连" }   else { Write-Warn2 "127.0.0.1:$MainPort 不可连" }

    Write-Head '系统代理 / DNS'
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $pe = (Get-ItemProperty -Path $key -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable
    $ps = (Get-ItemProperty -Path $key -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
    if ($pe -eq 1) { Write-Ok "系统代理开：$ps" } else { Write-Warn2 '系统代理关' }
    foreach ($i in @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.InterfaceAlias -ne 'Mullvad' })) {
        $d = @(Get-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        Write-Host "  DNS $($i.InterfaceAlias): $($d -join ',')"
    }
    if (Test-TcpPort 53) { Write-Ok 'mihomo DNS 监听 53' } else { Write-Warn2 'mihomo DNS 未监听 53' }

    Write-Head '守夜人 / 计划任务'
    $ts = Get-TaskState -TaskName $TaskName
    $own = Get-TaskOwnership -TaskName $TaskName -GuardPath (Join-Path $Root 'Guard.ps1')
    Write-Host ("  计划任务 {0}：状态 {1}，归属 {2}" -f $TaskName, $ts, $own)
    $gid = Read-GuardIdentity
    if (-not $gid) {
        Write-Warn2 '  身份文件为空（守夜人没在跑，或 v5 及更早的残留）'
    } elseif (Test-GuardIdentityMatch -Identity $gid) {
        Write-Ok ("  守夜人 pid " + $gid.Id + '，目录/进程/时间三项对得上')
    } else {
        Write-Warn2 ("  身份文件 pid " + $gid.Id + ' 与本目录或进程对不上（可能是别的安装复制过来的）')
    }
}

# ---------------------------------------------------------------------------
$isAdmin = $false
try { $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }

if ($Status) { Show-Status; exit 0 }

if (-not $isAdmin) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Stop) { $argList += '-Stop' }
    if ($FullExit) { $argList += '-FullExit' }
    if ($ExcludeCnApps) { $argList += '-ExcludeCnApps' }
    if ($NoDirectApps) { $argList += '-NoDirectApps' }
    if (-not [string]::IsNullOrWhiteSpace($DirectAppsFile)) { $argList += '-DirectAppsFile'; $argList += $DirectAppsFile }
    if ($NoSystemProxy) { $argList += '-NoSystemProxy' }
    if ($NoSystemDns) { $argList += '-NoSystemDns' }
    if ($NoCleanup) { $argList += '-NoCleanup' }
    if ($NoWatch) { $argList += '-NoWatch' }
    if ($SelfHeal) { $argList += '-SelfHeal' }
    if ($SystemDns) { $argList += '-SystemDns' }
    $line = (($argList | ForEach-Object { Quote-Arg $_ }) -join ' ')
    Write-Host '需要管理员权限，正在请求 UAC ...' -ForegroundColor Yellow
    $child = $null
    try { $child = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $line -Wait -PassThru }
    catch { Write-Err2 'UAC 被拒绝，无法继续'; exit 3 }
    if ($null -eq $child) { Write-Err2 'UAC 子进程没有起来'; exit 3 }
    exit $child.ExitCode
}

if ($Stop -or $FullExit) {
    Write-Head '停止'
    $stopOk = $true
    $fail = New-Object System.Collections.ArrayList
    if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    # 先发布停止请求（守夜人和已派生的自愈子进程都会看到），再取互斥锁做最终清理
    Set-Content -Path (Join-Path $StateDir 'guard.stop') -Value 'stop' -Encoding ASCII
    # 拿到锁才算"这次停止生效"。拿不到就什么都不清（清一半最危险），也不报告成功。
    $lk = Enter-InstallLock -TimeoutSec 120
    if (-not $lk) {
        # 拿不到锁就什么都不动：既不清代理也不消费快照，交给下一次 -Stop 完成清理。
        Write-Host ''
        Write-Err2 '另一次启动/停止仍持锁，本轮没有取得清理权；停止请求已发出，等它退出后再执行一次 -Stop'
        exit 2
    }
    try {
        $script:GuardQueryFailed = $false
        $guards = @(Get-GuardProcesses)
        if ($script:GuardQueryFailed -and $guards.Count -eq 0) {
            Write-Err2 'WMI 查询失败，无法确认守夜人状态'
            $stopOk = $false; [void]$fail.Add('守夜人状态未知（WMI 查询失败）')
        } elseif ($guards.Count -eq 0) {
            Write-Ok '没有在跑的守夜人'
        } else {
            Write-Host ('  等待守夜人自行退出（' + $guards.Count + ' 个：pid ' + (($guards | ForEach-Object { $_.Id }) -join ',') + '）...') -ForegroundColor DarkGray
            $deadline = (Get-Date).AddSeconds(45)
            $queryFailedSeen = $false
            while ((Get-Date) -lt $deadline) {
                $script:GuardQueryFailed = $false
                $q = @(Get-GuardProcesses)
                if ($script:GuardQueryFailed) { $queryFailedSeen = $true }
                if ($q.Count -eq 0) { break }
                Start-Sleep -Milliseconds 500
            }
            $script:GuardQueryFailed = $false
            $left = @(Get-GuardProcesses)
            if ($script:GuardQueryFailed) { $queryFailedSeen = $true }
            if ($queryFailedSeen -and $left.Count -eq 0) {
                Write-Err2 'WMI 查询失败，无法确认守夜人是否已退出'
                $stopOk = $false; [void]$fail.Add('守夜人状态未知（WMI 查询失败）')
            } elseif ($left.Count -eq 0) {
                Write-Ok '守夜人已自行退出'
            } else {
                foreach ($g in $left) {
                    if (-not (Test-GuardProcessIdentity -ProcessId $g.Id)) { Write-Warn2 ('pid ' + $g.Id + ' 已不是守夜人，跳过'); continue }
                    try { Stop-Process -Id $g.Id -Force -ErrorAction Stop; Write-Warn2 ('兜底强杀守夜人 pid ' + $g.Id) }
                    catch { Write-Err2 ('强杀 pid ' + $g.Id + ' 失败：' + $_.Exception.Message) }
                }
                Start-Sleep -Milliseconds 500
                if (@(Get-GuardProcesses).Count -eq 0) { Write-Ok '守夜人已停（兜底强杀）' }
                else { Write-Err2 '守夜人仍在运行，请手工结束'; $stopOk = $false; [void]$fail.Add('守夜人未退出') }
            }
        }
        # 计划任务按目录指纹命名，删除前先核对动作指向本目录，避免误删别的安装
        $mineDel = Get-TaskOwnership -TaskName $TaskName -GuardPath (Join-Path $Root 'Guard.ps1')
        if ($mineDel -eq 'missing') {
            Write-Host '  计划任务不存在，跳过删除' -ForegroundColor DarkGray
        } elseif ($mineDel -eq 'other') {
            Write-Warn2 ('计划任务 ' + $TaskName + ' 指向别的目录，未删除')
        } elseif ($mineDel -eq 'query-failed') {
            Write-Warn2 ('计划任务 ' + $TaskName + ' 归属查不清，未删除')
        } else {
            $delOut = (& schtasks.exe /delete /f /tn $TaskName 2>&1 | Out-String)
            if ($LASTEXITCODE -ne 0) {
                Write-Err2 ('删除计划任务失败（rc=' + $LASTEXITCODE + '）：' + $delOut.Trim())
                $stopOk = $false; [void]$fail.Add('计划任务未删除')
            }
        }
        Remove-Item -Path (Join-Path $StateDir 'guard.identity') -Force -ErrorAction SilentlyContinue
        Remove-Item -Path (Join-Path $StateDir 'guard.pid') -Force -ErrorAction SilentlyContinue
        # v5.2 及更早用固定任务名 MullvadSmartGuard：同目录的残留也一并清掉，
        # 但仍然先核对任务动作指向本目录，别删另一个安装的。
        $legacyName = 'MullvadSmartGuard'
        if ($TaskName -ne $legacyName) {
            $mineLegacy = Get-TaskOwnership -TaskName $legacyName -GuardPath (Join-Path $Root 'Guard.ps1')
            if ($mineLegacy -eq 'mine') {
                $lo = (& schtasks.exe /delete /f /tn $legacyName 2>&1 | Out-String)
                if ($LASTEXITCODE -ne 0) {
                    Write-Warn2 ('旧任务 ' + $legacyName + ' 删除失败（rc=' + $LASTEXITCODE + '）：' + $lo.Trim())
                } else {
                    Write-Warn2 ('已删除旧版本的固定任务名 ' + $legacyName)
                }
            }
        }
        # 先关代理，再处理 DNS；前面的告警不能跳过完整退出。
        if (-not $NoSystemProxy) {
            try { Set-SystemProxy -On $false }
            catch { Write-Warn2 ('关闭代理出错，稍后复核：' + $_.Exception.Message) }
        }
        if (Test-Path $DnsBackup) {
            try { Set-SystemDns -On $false -KeepBackup:$FullExit | Out-Null }
            catch { Write-Warn2 ('DNS 还原出错：' + $_.Exception.Message) }
        }
        if ($FullExit) {
            $mullvadOk = $false
            try { $mullvadOk = Stop-MullvadComplete }
            catch { Write-Err2 ('退出 Mullvad 出错：' + $_.Exception.Message) }
            if (-not $mullvadOk) {
                $stopOk = $false
                [void]$fail.Add('Mullvad 完整退出未完成')
            }
        }

        # 断开隧道可能重新写入 DNS。普通停止也要处理无备份的回环残留。
        $loopback = @()
        try { $loopback = @(Get-AdaptersWithLoopbackDns) }
        catch { Write-Warn2 ('首次检查 DNS 失败，稍后复核：' + $_.Exception.Message) }
        if ($loopback.Count -or ($FullExit -and (Test-Path $DnsBackup))) {
            try { Set-SystemDns -On $false -SweepAdapters $loopback | Out-Null }
            catch { Write-Warn2 ('DNS 补偿还原出错：' + $_.Exception.Message) }
        }

        # 只有实际依赖本地解析器才阻止停内核；查询故障单独报告。
        try { $loopback = @(Get-AdaptersWithLoopbackDns) }
        catch {
            $loopback = $null
            Write-Err2 ('无法复核活动网卡 DNS，保留本地解析器：' + $_.Exception.Message)
            $stopOk = $false; [void]$fail.Add('DNS 状态未知')
        }
        if ($null -ne $loopback) {
            if ($loopback.Count) {
                Write-Err2 ('DNS 恢复未完成，保留本地解析器：' + ($loopback.Name -join ', '))
                $stopOk = $false; [void]$fail.Add('DNS 恢复未完成')
            } else {
                try { Stop-ProxyPair }
                catch {
                    Write-Err2 ('停止内核出错：' + $_.Exception.Message)
                    $stopOk = $false; [void]$fail.Add('停止内核出错')
                }
            }
        }
        if (-not $NoCleanup -and (Test-Path $CleanupScript)) {
            Write-Head '清理运行期日志 / 缓存'
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CleanupScript
            if ($LASTEXITCODE -ne 0) { $stopOk = $false; [void]$fail.Add('日志/缓存清理失败') }
        } elseif ($NoCleanup) { Write-Warn2 '按 -NoCleanup 跳过清理' }
        # 结果复核：端口与内核都不该还活着
        foreach ($pt in @($MainPort, $BridgePort)) {
            if (Test-TcpPort $pt) { Write-Err2 ('端口 ' + $pt + ' 仍在监听'); $stopOk = $false; [void]$fail.Add('端口 ' + $pt + ' 仍在监听') }
        }
        $kern = Get-KernelProcesses -IncludeForeign
        if ($kern.Mine.Count -gt 0) {
            Write-Err2 ('本目录的内核仍在：' + (($kern.Mine | ForEach-Object { $_.ProcessName + '(' + $_.Id + ')' }) -join ','))
            $stopOk = $false; [void]$fail.Add('内核未退出')
        } elseif ($kern.Other.Count -gt 0) {
            Write-Warn2 ('另有别的安装/程序的内核在跑（未处理）：' + (($kern.Other | ForEach-Object { $_.Proc.ProcessName + '(' + $_.Proc.Id + ')' }) -join ','))
        }
        if (-not $NoSystemProxy) {
            $peNow = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable
            if ($peNow -ne 0) { Write-Err2 ('系统代理没关干净（ProxyEnable=' + $peNow + '）'); $stopOk = $false; [void]$fail.Add('系统代理未关闭') }
        }
    } finally { Exit-InstallLock $lk }
    Write-Host ''
    if ($stopOk) {
        if ($FullExit) {
            Write-Host '已完整退出：分流关闭、活动网卡无本地 DNS 依赖、Mullvad 托盘已退出、MullvadVPN 服务已停止。' -ForegroundColor Cyan
        } else {
            Write-Host '已停止。Mullvad 隧道本身没动，需要关就 mullvad disconnect。' -ForegroundColor Cyan
        }
        exit 0
    }
    Write-Host ('停止未完成：' + ($fail -join '；') + '。看 logs\guard.log、logs\main.err.log。') -ForegroundColor Red
    exit 1
}

# ---- 拿互斥锁；锁内处理停止标记（自愈子进程遇到停止请求立即放弃，不去抢着起内核）----
$lk = Enter-InstallLock -TimeoutSec 90
if (-not $lk) { Write-Err2 '90 秒内没拿到启动/停止互斥锁（另一次启动或停止正在跑），本次退出'; exit 5 }
try {
    if ($SelfHeal) {
        $flag = Test-StopRequested
        if ($flag) {
            Write-Warn2 ('自愈启动发现停止请求（' + $flag + '）-> 放弃启动')
            exit 0
        }
    } else {
        $newer = New-Object System.Collections.ArrayList
        foreach ($mk in @('guard.stop','watch.stop')) {
            $p = Join-Path $StateDir $mk
            if (-not (Test-Path $p)) { continue }
            if ((Get-Item $p).LastWriteTimeUtc -gt $MyStartUtc) { [void]$newer.Add($mk); continue }
            Remove-Item $p -Force -ErrorAction SilentlyContinue
        }
        if ($newer.Count -gt 0) {
            Write-Err2 ('有比本次启动更新的停止请求（' + ($newer -join ',') + '），本次不启动；要启动请再执行一次')
            exit 4
        }
    }

    Write-Head '0/5 清理上次运行留下的日志 / 缓存（只截尾，不删配置）'
    if (-not $NoCleanup -and (Test-Path $CleanupScript)) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CleanupScript -StartupTrim -Quiet
    } else { Write-Warn2 '按参数跳过清理' }

    Write-Head '1/5 确保 Mullvad 隧道就绪'
    # 上次完整退出后 MullvadVPN 服务处于 Stopped：先启动服务、等 CLI 可用，再连接（不改变原有启动类型）
    if (-not (Start-MullvadServiceIfNeeded)) { Write-Host '国内直连不受影响，国外线路起不来。'; exit 1 }
    Ensure-AntiCensorship
    if (-not (Ensure-MullvadConnected)) { Write-Host '国内直连不受影响，国外线路起不来。'; exit 1 }
    $sr = Test-StopRequested
    if ($sr) { Write-Warn2 ('1/5 期间收到停止请求（' + $sr + '）-> 放弃启动，本目录没有留下任何东西'); exit 6 }

    Write-Head '2/5 拆分隧道：主实例排除、桥实例保留、国内软件可选排除'
    Ensure-SplitTunnel

    $sr = Test-StopRequested
    if ($sr) { Write-Warn2 ('2/5 期间收到停止请求（' + $sr + '）-> 放弃启动'); exit 6 }
    Write-Head '3/5 启动双实例'
    if (-not (Start-ProxyPair)) { Write-Err2 '双实例启动失败'; exit 1 }
    $sr = Test-StopRequested
    if ($sr) { Write-Warn2 ('3/5 起来后发现停止请求（' + $sr + '）-> 回滚内核'); Stop-ProxyPair; exit 6 }

    # 3.5/5 桥出口门禁：接管系统代理前先确认桥实例出口是 Mullvad，泄漏即回滚、不碰代理与 DNS
    Write-Head '3.5/5 桥出口预检（接管系统代理前）'
    $bridgeVerdict = $null
    try {
        $br = Get-ProxyHttp -Url 'https://am.i.mullvad.net/json' -Address "127.0.0.1:$BridgePort" -TimeoutSec 10 -ExitCheck
        $bridgeVerdict = Get-ExitVerdict -Code $br.Code -Body $br.Body
    } catch {
        Write-Err2 ('桥出口预检请求失败：' + $_.Exception.Message)
    }
    if ($null -eq $bridgeVerdict -or $bridgeVerdict.Verdict -ne 'mullvad') {
        if ($null -ne $bridgeVerdict -and $bridgeVerdict.Verdict -eq 'not-mullvad') {
            Write-Err2 ('桥出口预检失败：检测到非 Mullvad 出口（mullvad_exit_ip=false，实际出口 ' + $bridgeVerdict.Ip + '）')
        } else {
            Write-Err2 '桥出口预检失败：无法确认桥出口为 Mullvad'
        }
        Write-Err2 '回滚双实例，不接管系统代理也不改系统 DNS'
        Stop-ProxyPair
        exit 1
    }
    Write-Ok ('桥出口预检通过：ip=' + $bridgeVerdict.Ip + ' ' + $bridgeVerdict.Country + ' ' + $bridgeVerdict.City + ' relay=' + $bridgeVerdict.Relay)

    Write-Head '4/5 接管系统代理'
    if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    $ProxyPolicy = Join-Path $StateDir 'proxy-policy.json'
    $proxyPolicyMode = ''
    if (Test-Path $ProxyPolicy) {
        try { $proxyPolicyMode = [string](Get-Content $ProxyPolicy -Raw -Encoding UTF8 | ConvertFrom-Json).mode } catch { $proxyPolicyMode = '' }
    }
    if ($SelfHeal -and $proxyPolicyMode -eq 'off') {
        Write-Warn2 '自愈启动：沿用上次的 -NoSystemProxy，跳过系统代理接管'
    } elseif ($NoSystemProxy) {
        Write-Warn2 '按参数跳过系统代理'
        if (-not $SelfHeal) { Set-Content -Path $ProxyPolicy -Value '{"mode":"off"}' -Encoding UTF8 }
    } else {
        Set-SystemProxy -On $true
        if (-not $SelfHeal) { Set-Content -Path $ProxyPolicy -Value '{"mode":"on"}' -Encoding UTF8 }
    }
    $sr = Test-StopRequested
    if ($sr) {
        Write-Warn2 ('4/5 期间收到停止请求（' + $sr + '）-> 回滚代理与内核')
        if (-not $NoSystemProxy) { Set-SystemProxy -On $false }
        Stop-ProxyPair
        exit 6
    }

    Write-Head '5/5 接管系统 DNS（可选，国内软件才能正常解析）'
    $DnsPolicy = Join-Path $StateDir 'dns-policy.json'
    $policyMode = ''
    if (Test-Path $DnsPolicy) {
        try { $policyMode = [string](Get-Content $DnsPolicy -Raw -Encoding UTF8 | ConvertFrom-Json).mode } catch { $policyMode = '' }
    }
    if ($SelfHeal -and $policyMode -eq 'off') {
        Write-Warn2 '自愈启动：沿用上次的 -NoSystemDns，跳过系统 DNS 接管'
    } elseif ($NoSystemDns) {
        Write-Warn2 '按 -NoSystemDns 跳过系统 DNS 接管'
        if (-not $SelfHeal) { Set-Content -Path $DnsPolicy -Value '{"mode":"off"}' -Encoding UTF8 }
    } else {
        $dnsOk = Set-SystemDns -On $true
        if (-not $SelfHeal) { Set-Content -Path $DnsPolicy -Value '{"mode":"on"}' -Encoding UTF8 }
        if (-not $dnsOk) { Write-Warn2 'DNS 接管未生效（本地解析器未就绪）-> 保留用户意图 on，下次启动重试' }
    }

    if (-not (Test-Exits)) {
        Write-Err2 '出口自检发现非 Mullvad 出口 -> 立即关闭系统代理、还原 DNS、停止双实例'
        if (-not $NoSystemProxy) { Set-SystemProxy -On $false }
        Set-SystemDns -On $false | Out-Null
        Stop-ProxyPair
        exit 1
    }
    Test-Dns

    # 守夜人：每 30 秒自检链路，挂了自动修
    if (-not $NoWatch) {
        $WatchScript = Join-Path $Root 'Guard.ps1'
        if (Test-Path $WatchScript) {
            if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
            $pending = @(@('guard.stop','watch.stop') | ForEach-Object { Join-Path $StateDir $_ } | Where-Object { Test-Path $_ })
            if ($pending.Count -gt 0) {
                Write-Warn2 ('期间收到停止请求（' + (Split-Path -Leaf $pending[0]) + '），跳过守夜人启动')
                $script:WatchStartOk = $false
            } else {
                $w = @(Get-GuardProcesses)
                if ($w.Count -eq 0) {
                    $line = (Quote-Arg (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')) + ' -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + (Quote-Arg $WatchScript)
                    $rc = Start-Detached $line
                    $started = $null
                    if ($rc -eq 0) {
                        $wait = [Diagnostics.Stopwatch]::StartNew()
                        do {
                            $idNow = Read-GuardIdentity
                            if (Test-GuardIdentityMatch -Identity $idNow) { $started = $idNow; break }
                            $remainingMs = 15000 - $wait.ElapsedMilliseconds
                            if ($remainingMs -le 0) { break }
                            Start-Sleep -Milliseconds ([Math]::Min(300, [int]$remainingMs))
                        } while ($wait.ElapsedMilliseconds -lt 15000)
                    }
                    if ($started) {
                        Write-Ok ('守夜人已启动 (pid ' + $started.Id + '，WMI 派生）')
                    } else {
                        Write-Err2 ('守夜人启动失败或身份未通过验证（WMI rc=' + $rc + '）')
                        $script:WatchStartOk = $false
                    }
                } else {
                    Write-Ok "守夜人已在运行 (pid $(($w | ForEach-Object { $_.Id }) -join ','))"
                }
            }
        } else {
            Write-Err2 ('找不到守夜人脚本：' + $WatchScript)
            $script:WatchStartOk = $false
        }
    } else { Write-Warn2 '按 -NoWatch 跳过守夜人' }
} finally { Exit-InstallLock $lk }

Write-Host ''
Write-Host '完成。浏览器直接上网即按域名分流：国内直连、国外走 Mullvad。' -ForegroundColor Cyan
Write-Host '看状态： .\Start-MullvadSmart.ps1 -Status' -ForegroundColor Cyan
Write-Host '关闭分流： .\Start-MullvadSmart.ps1 -Stop（完整退出含 Mullvad 加 -FullExit）' -ForegroundColor Cyan
if (-not $script:WatchStartOk) { Write-Warn2 '分流已运行，但守夜人没起来 —— mihomo 异常退出时不会自动修复'; exit 1 }
