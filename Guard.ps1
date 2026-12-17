#requires -Version 5.1
# Mullvad 智能分流 · 守夜人 v6.5
# 每 30 秒巡检：代理死了关代理、Mullvad 断了还原 DNS、内核真死了重新拉起、慢/堵中继连续异常自动换节点。
# 停止请求每秒都看：state\guard.stop（正式）与 state\watch.stop（旧，兼容过渡）；标记由启动脚本在显式启动时清理。
# 自愈与启动/停止共用同一把互斥锁（Local\MullvadSmart-<目录哈希>），拿到锁后先复查停止标记再动手。
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogDir = Join-Path $Root 'logs'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$LogFile = Join-Path $LogDir 'guard.log'
$StopFlags = @((Join-Path $Root 'state\guard.stop'), (Join-Path $Root 'state\watch.stop'))
# 身份文件供启动与停止脚本在无法读取进程命令行时核对实例。
$IdentFile = Join-Path $Root 'state\guard.identity'
$StartScript = Join-Path $Root 'Start-MullvadSmart.ps1'
$MV = 'C:\Program Files\Mullvad VPN\resources\mullvad.exe'

$_h = [Security.Cryptography.MD5]::Create()
$LockName = 'Local\MullvadSmart-' + ([BitConverter]::ToString($_h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant()))).Replace('-', '').Substring(0, 16))
# 守夜人自己的单实例锁：同一安装目录只允许一个实例，持有到退出
$GuardLockName = 'Local\MullvadSmartGuard-' + ([BitConverter]::ToString($_h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant()))).Replace('-', '').Substring(0, 16))
$_h.Dispose()

function L([string]$m) { Add-Content -Path $LogFile -Value ('[' + (Get-Date -Format 'MM-dd HH:mm:ss') + '] ' + $m) -Encoding UTF8 }
function Get-Ssid {
    $out = & netsh wlan show interfaces 2>$null
    foreach ($l in $out) { if ($l -match '^\s*SSID\s*:\s*(.+?)\s*$') { return $Matches[1] } }
    return $null
}
function Test-BlockedSsid([string]$Ssid) {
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
function Test-StopRequested {
    foreach ($f in $StopFlags) { if (Test-Path $f) { return $f } }
    return $null
}
# 可被打断的等待：每秒看一次停止标记；返回 $true = 继续，$false = 收到停止请求
function Wait-Tick([int]$Seconds) {
    for ($i = 0; $i -lt $Seconds; $i++) {
        if (Test-StopRequested) { return $false }
        Start-Sleep -Seconds 1
    }
    return (-not (Test-StopRequested))
}
# 传参给子进程时给带空格的路径加引号
function Quote-Arg([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return '""' }
    if ($s -match '\s') { return ('"' + $s + '"') }
    return $s
}
function Enter-Lock([int]$TimeoutSec) {
    $m = New-Object System.Threading.Mutex($false, $LockName)
    $ok = $false
    try { $ok = $m.WaitOne([TimeSpan]::FromSeconds($TimeoutSec)) }
    catch [System.Threading.AbandonedMutexException] { $ok = $true }
    catch { $ok = $false }
    if (-not $ok) { try { $m.Dispose() } catch { }; return $null }
    return $m
}
function Exit-Lock($m) {
    if ($null -eq $m) { return }
    try { $m.ReleaseMutex() } catch { }
    try { $m.Dispose() } catch { }
}

$flag = Test-StopRequested
if ($flag) { L ('启动即发现停止标记 ' + (Split-Path -Leaf $flag) + ' -> 直接退出'); exit 0 }

$backupPath = Join-Path $Root 'state\dns-backup.json'

function Restore-GuardDns {
    $restore = Join-Path $Root 'Restore-Network.ps1'
    if ((Test-Path $restore) -and (Test-Path $backupPath) -and -not (Test-StopRequested)) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $restore -DnsOnly -KeepBackup 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { L 'DNS 临时还原完成，保留备份供重连矫正' }
        else { L '[WARN] DNS 还原失败，保留备份待重试' }
    }
}

# 调用方持有启动/停止锁。监听故障和主实例出口故障共用一次自愈冷却。
function Start-GuardSelfHeal([string]$Reason) {
    if (((Get-Date) - $lastRevive).TotalSeconds -lt 120) { return }
    if ((Test-StopRequested) -or (Test-BlockedSsid (Get-Ssid)) -or (Test-StopRequested)) { return }
    $line = '-NoProfile -ExecutionPolicy Bypass -File ' + (Quote-Arg $StartScript) + ' -NoWatch -SelfHeal'
    L ($Reason + ' -> 启动 -SelfHeal')
    $script:lastRevive = Get-Date
    $script:deadCount = $script:mainOnlyFailures = 0
    $result = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('powershell.exe ' + $line) } -ErrorAction Stop
    if ($result.ReturnValue -ne 0) { L ('[WARN] 自愈启动失败 rc=' + $result.ReturnValue) }
}

function Test-KernelListener([string]$Name, [int]$Port) {
    $expected = Join-Path $Root ("core\$Name.exe")
    $owners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::') } |
        Select-Object -ExpandProperty OwningProcess)
    foreach ($proc in (Get-Process -Name $Name -ErrorAction SilentlyContinue)) {
        $pPath = $null
        try { $pPath = $proc.Path } catch { $pPath = $null }
        if ($owners -contains $proc.Id -and $pPath -ieq $expected) { return $true }
    }
    return $false
}

# status 和 reconnect 均在独立进程中限时执行，不让 CLI 卡住巡检。
function Invoke-GuardCli([string]$Command) {
    $p = New-Object System.Diagnostics.Process
    try {
        $p.StartInfo.FileName = $MV
        $p.StartInfo.Arguments = $Command
        $p.StartInfo.UseShellExecute = $false
        $p.StartInfo.CreateNoWindow = $true
        $p.StartInfo.RedirectStandardOutput = $true
        $p.StartInfo.RedirectStandardError = $true
        if (-not $p.Start()) { throw '启动失败' }
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (-not $p.WaitForExit(500)) {
            if ($timer.Elapsed.TotalSeconds -ge 10 -or (Test-StopRequested)) {
                $p.Kill()
                throw '超时或收到停止请求'
            }
        }
        if (-not $stdout.Wait(500)) { throw '读取输出超时' }
        return @{ Code = $p.ExitCode; Text = $stdout.Result.Trim() }
    } catch {
        L ("[WARN] mullvad $Command 调用失败：" + $_.Exception.Message)
        return @{ Code = -1; Text = '' }
    } finally { $p.Dispose() }
}

function Test-MullvadAdapter {
    try {
        return [bool](Get-NetIPAddress -InterfaceAlias 'Mullvad' -AddressFamily IPv4 -ErrorAction Stop)
    } catch { return $false }
}

function Test-MullvadExit {
    param([string]$ProxyUrl = 'http://127.0.0.1:7890')
    $client = $null
    try {
        [void][Reflection.Assembly]::Load('System.Net.Http, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.Proxy = New-Object Net.WebProxy($ProxyUrl, $false)
        $handler.UseProxy = $true
        $handler.AllowAutoRedirect = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(8)
        $request = $client.GetStringAsync('https://am.i.mullvad.net/json')
        while (-not $request.Wait(500)) {
            if (Test-StopRequested) { return @{ State = 'error'; Detail = '收到停止请求' } }
        }
        if (-not $request.Result.TrimStart().StartsWith('{')) { throw 'JSON 顶层不是对象' }
        $json = ConvertFrom-Json -InputObject $request.Result -ErrorAction Stop
        if ($json.mullvad_exit_ip -isnot [bool]) { throw '顶层 mullvad_exit_ip 缺失或不是布尔值' }
        if ($json.mullvad_exit_ip -eq $true) { return @{ State = 'mullvad'; Detail = 'mullvad_exit_ip=true' } }
        return @{ State = 'not-mullvad'; Detail = 'mullvad_exit_ip=false' }
    } catch {
        return @{ State = 'error'; Detail = $_.Exception.GetBaseException().Message }
    } finally { if ($client) { $client.Dispose() } }
}

# 单端点传输层探测：仅读响应头；任何 HTTP 状态码（含 401/403/429/5xx）均视为链路可达，避免把上游过载误判为中继故障。
function Test-EndpointTransport {
    param([string]$Url, [string]$ProxyUrl = 'http://127.0.0.1:7890', [int]$TimeoutSec = 6)
    $client = $null
    $response = $null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        [void][Reflection.Assembly]::Load('System.Net.Http, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.Proxy = New-Object Net.WebProxy($ProxyUrl, $false)
        $handler.UseProxy = $true
        $handler.AllowAutoRedirect = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $reqTask = $client.GetAsync($Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead)
        while (-not $reqTask.Wait(500)) {
            if (Test-StopRequested) {
                try { $client.CancelPendingRequests() } catch { }
                return @{ Reachable = $false; Code = 0; ElapsedMs = [int]$sw.ElapsedMilliseconds; Detail = '收到停止请求'; Aborted = $true }
            }
        }
        $response = $reqTask.GetAwaiter().GetResult()
        $code = [int]$response.StatusCode
        return @{ Reachable = $true; Code = $code; ElapsedMs = [int]$sw.ElapsedMilliseconds; Detail = "HTTP $code"; Aborted = $false }
    } catch {
        return @{ Reachable = $false; Code = 0; ElapsedMs = [int]$sw.ElapsedMilliseconds; Detail = $_.Exception.GetBaseException().Message; Aborted = $false }
    } finally {
        if ($response) { $response.Dispose() }
        if ($client) { $client.Dispose() }
    }
}

# 中继业务质量探测（与 am.i.mullvad.net 身份/防泄漏检查解耦）：
# 仅在「中性境外端点不可达」或「chatgpt.com/backend-api/codex/models 与 api.openai.com/v1/models 同时传输层失败/超时」时判退化。
function Test-RelayHealth {
    param([string]$ProxyUrl = 'http://127.0.0.1:7890', [int]$TimeoutSec = 6)
    $neutral = Test-EndpointTransport -Url 'https://www.google.com/generate_204' -ProxyUrl $ProxyUrl -TimeoutSec $TimeoutSec
    if ($neutral.Aborted) { return @{ Healthy = $true; Aborted = $true; Summary = 'aborted' } }
    $codex = Test-EndpointTransport -Url 'https://chatgpt.com/backend-api/codex/models' -ProxyUrl $ProxyUrl -TimeoutSec $TimeoutSec
    if ($codex.Aborted) { return @{ Healthy = $true; Aborted = $true; Summary = 'aborted' } }
    $parts = @(
        ("google_204=$($neutral.Detail)/$($neutral.ElapsedMs)ms"),
        ("codex_models=$($codex.Detail)/$($codex.ElapsedMs)ms")
    )
    $openaiFailed = $false
    if (-not $codex.Reachable) {
        $openai = Test-EndpointTransport -Url 'https://api.openai.com/v1/models' -ProxyUrl $ProxyUrl -TimeoutSec $TimeoutSec
        if ($openai.Aborted) { return @{ Healthy = $true; Aborted = $true; Summary = 'aborted' } }
        $parts += "openai_models=$($openai.Detail)/$($openai.ElapsedMs)ms"
        if (-not $openai.Reachable) { $openaiFailed = $true }
    }
    $healthy = ($neutral.Reachable -and (-not $openaiFailed))
    return @{ Healthy = $healthy; Aborted = $false; Summary = ($parts -join ', ') }
}

# 矫正已备份的物理出口和 Mullvad 网卡 DNS（保持 127.0.0.1，避免 Mullvad 重连把低跃点网卡改回 10.64.0.1 导致国内排除软件解析到海外 CDN）；保留 Tailscale 自己的 DNS。
# 注：bridge.yaml 自带独立 DNS（10.64.0.1），不受 Windows Mullvad 网卡 DNS 影响。
function Repair-Dns {
    $polFile = Join-Path $Root 'state\dns-policy.json'
    if (-not (Test-Path $polFile)) { return }
    $pol = ''
    try { $pol = [string](Get-Content $polFile -Raw -Encoding UTF8 | ConvertFrom-Json).mode } catch { }
    if ($pol -ne 'on') { return }
    if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) { return }
    try {
        $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8 -ErrorAction Stop) -ErrorAction Stop
        $saved = @($parsed)
    } catch { L '[WARN] DNS 备份不可读，跳过矫正'; return }
    $targets = @('Mullvad')
    try {
        $t = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
              Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne 'Mullvad' -and $_.InterfaceAlias -ne 'Tailscale' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1).InterfaceAlias
        if ($t) { $targets += $t }
    } catch { }
    $changed = @()
    foreach ($a in ($targets | Select-Object -Unique)) {
        $ad = Get-NetAdapter -Name $a -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ieq $a -and $_.Status -eq 'Up' } | Select-Object -First 1
        if (-not $ad) { continue }
        $idx = $ad.InterfaceIndex
        $inBackup = $false
        foreach ($entry in $saved) {
            $guid = [string]$entry.Guid
            if ([string]::IsNullOrWhiteSpace($guid)) { $guid = [string]$entry.InterfaceGuid }
            $hasGuid = -not [string]::IsNullOrWhiteSpace($guid)
            # 隧道重建可能更换 GUID。物理网卡只有旧备份才允许同一条记录的索引和别名兜底。
            if (($hasGuid -and $ad.InterfaceGuid -ieq $guid) -or
                ($a -ieq 'Mullvad' -and $entry.Alias -ieq 'Mullvad') -or
                (-not $hasGuid -and $entry.Index -eq $idx -and $entry.Alias -ieq $a)) {
                $inBackup = $true
                break
            }
        }
        if (-not $inBackup) { continue }
        $cur = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
        if ($cur.Count -eq 1 -and $cur[0] -eq '127.0.0.1') { continue }
        try {
            Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '127.0.0.1' -ErrorAction Stop
            $changed += $ad.Name
        } catch { L ("DNS 漂移矫正失败 $a：" + $_.Exception.Message) }
    }
    if ($changed.Count -gt 0) {
        ipconfig /flushdns | Out-Null
        L ('DNS 漂移已矫正为 127.0.0.1，网卡：' + ($changed -join ','))
    }
}

function Restore-GuardProxy([string]$Key) {
    $policyPath = Join-Path $Root 'state\proxy-policy.json'
    if (Test-Path -LiteralPath $policyPath -ErrorAction Stop) {
        try {
            $policy = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8 -ErrorAction Stop) -ErrorAction Stop
            if ($policy.mode -eq 'off') { return }
        } catch { L '[WARN] 系统代理策略不可读，跳过开启'; return }
    }
    if ((Test-BlockedSsid (Get-Ssid)) -or (Test-StopRequested)) { return }
    $expected = '127.0.0.1:7890'
    $server = (Get-ItemProperty -Path $Key -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
    if ($server -ne $expected) {
        Set-ItemProperty -Path $Key -Name ProxyServer -Value $expected -Type String -ErrorAction Stop
        if ((Get-ItemProperty -Path $Key -Name ProxyServer -ErrorAction Stop).ProxyServer -ne $expected) {
            L '[WARN] ProxyServer 读回不一致，跳过开启系统代理'
            return
        }
    }
    if (Test-StopRequested) { return }
    Set-ItemProperty -Path $Key -Name ProxyEnable -Value 1 -Type DWord -ErrorAction Stop
    L '双实例、Mullvad 网卡和主实例出口验证通过 -> 重新打开系统代理 127.0.0.1:7890'
}

# 单实例：拿不到锁说明本目录已有守夜人在跑，直接退出。
# 否则计划任务与 WMI 两条启动路径会各起一个，互相覆盖身份文件。
$GuardMutex = New-Object System.Threading.Mutex($false, $GuardLockName)
$haveGuardLock = $false
$myStart = ''
try {
    try { $haveGuardLock = $GuardMutex.WaitOne(0) }
    catch [System.Threading.AbandonedMutexException] {
        $haveGuardLock = $true
        L '检测到上个守夜人异常退出，已接管遗弃的单实例锁'
    }
    if (-not $haveGuardLock) {
        L '已有守夜人实例在跑（未取得单实例锁）-> 直接退出'
        exit 0
    }

    L '守夜人 v6.5 启动（30s 巡检 / 1s 响应停止 / 单实例锁 / 身份文件含创建时间 / 慢中继业务探测）'
    # 身份文件：pid + 进程创建时间。只记 pid 会把"系统后来把同一 pid 分给别人"当成守夜人。
    try {
        $pd = Split-Path -Parent $IdentFile
        if (-not (Test-Path $pd)) { New-Item -ItemType Directory -Path $pd -Force | Out-Null }
        try { $myStart = (Get-Process -Id $PID).StartTime.ToUniversalTime().ToString('o') } catch { }
        $obj = [pscustomobject]@{ pid = $PID; created = $myStart; root = $Root }
        Set-Content -Path $IdentFile -Value ($obj | ConvertTo-Json -Compress) -Encoding UTF8
    } catch { L ('写身份文件失败：' + $_.Exception.Message) }
    $deadCount = 0
    $lastRevive = [datetime]::MinValue
    $lastReconnect = [datetime]::MinValue
    $lastSlowReconnect = [datetime]::MinValue
    $dataFailures = 0
    $mainOnlyFailures = 0
    $relaySlowCount = 0
    $round = 0

    while ($true) {
        $flag = Test-StopRequested
        if ($flag) { L ('收到停止标记 ' + (Split-Path -Leaf $flag) + ' -> 退出'); break }
        try {
            $ssid = Get-Ssid
            $forbidden = Test-BlockedSsid $ssid
            if ($forbidden) {
                if ((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable -eq 1) {
                    Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -Value 0 -Type DWord
                    L ('SSID=' + $ssid + ' 属禁用网络 -> 只关系统代理，不做任何恢复动作')
                }
                $deadCount = $dataFailures = $mainOnlyFailures = $relaySlowCount = $round = 0
                if (-not (Wait-Tick 30)) { L '收到停止标记（等待期间）-> 退出'; break }
                continue
            }

            $mainOk = Test-KernelListener 'mihomo' 7890
            $bridgeOk = Test-KernelListener 'mihomo-bridge' 17891
            $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            $pe = (Get-ItemProperty -Path $key -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable
            if (Test-StopRequested) { break }

            if (-not ($mainOk -and $bridgeOk)) {
                $deadCount++
                $dataFailures = $mainOnlyFailures = $relaySlowCount = $round = 0
                L "[WARN] 代理异常第 $deadCount 轮：mihomo/7890=$mainOk，mihomo-bridge/17891=$bridgeOk"
                if ($pe -eq 1) {
                    Set-ItemProperty -Path $key -Name ProxyEnable -Value 0 -Type DWord
                    L '代理异常 -> 关闭系统代理'
                }
                $lk = Enter-Lock 0
                if ($lk) {
                    try {
                        if (Test-StopRequested) { break }
                        Restore-GuardDns
                        if ($deadCount -ge 2) { Start-GuardSelfHeal '双实例或监听端口连续异常' }
                    } finally { Exit-Lock $lk }
                } else { L '启动/停止锁忙，本轮跳过 DNS 还原及自愈' }
            } else {
                $deadCount = 0
                $status = Invoke-GuardCli 'status'
                $rc = $status.Code
                $stText = $status.Text
                if (Test-StopRequested) { break }
                if (($rc -eq 0) -and ($stText -match '^Connected(?:\s|$)')) {
                    $ready = Test-MullvadAdapter
                    if (Test-StopRequested) { break }
                    $mainOnly = $false
                    $tunnelFailed = -not $ready
                    if (-not $ready) {
                        L '[WARN] Connected 但 Mullvad 网卡尚无 IPv4'
                    } elseif ($round % 2 -eq 0 -or $dataFailures -gt 0 -or $mainOnlyFailures -gt 0 -or $pe -ne 1) {
                        # 首轮、失败后和重新开启系统代理前都要验证主实例。
                        $probe = Test-MullvadExit
                        if (Test-StopRequested) { break }
                        $port = 7890
                        if ($probe.State -eq 'error') {
                            L ("[WARN] 7890 出口探测异常：" + $probe.Detail)
                            $probe = Test-MullvadExit -ProxyUrl 'http://127.0.0.1:17891'
                            if (Test-StopRequested) { break }
                            $port = 17891
                            if ($probe.State -eq 'mullvad') { $mainOnly = $true }
                            elseif ($probe.State -eq 'error') { L ("[WARN] 17891 也失败，疑似隧道或探测站异常：" + $probe.Detail) }
                        }
                        $tunnelFailed = $probe.State -ne 'mullvad'
                        if ($probe.State -eq 'not-mullvad') {
                            L "[FAIL] 检测到非 Mullvad 出口（$port），立即关闭系统代理"
                            Set-ItemProperty -Path $key -Name ProxyEnable -Value 0 -Type DWord -ErrorAction Stop
                        }
                    }
                    if ($mainOnly) {
                        $dataFailures = $relaySlowCount = $round = 0
                        $mainOnlyFailures++
                        L "[WARN] 17891 出口正常，仅 7890 连续异常 $mainOnlyFailures 轮"
                        if ($mainOnlyFailures -ge 2) {
                            $lk = Enter-Lock 0
                            if ($lk) {
                                try { Start-GuardSelfHeal '桥实例出口正常，主实例连续探测失败' }
                                finally { Exit-Lock $lk }
                            } else { L '启动/停止锁忙，本轮跳过主实例自愈' }
                        }
                    } elseif (-not $tunnelFailed) {
                        $round++
                        $dataFailures = $mainOnlyFailures = 0
                        $lk = Enter-Lock 0
                        if ($lk) {
                            try {
                                if (Test-StopRequested) { break }
                                if (-not (Test-BlockedSsid (Get-Ssid)) -and -not (Test-StopRequested)) {
                                    Repair-Dns
                                    if ($pe -ne 1 -and -not (Test-StopRequested)) { Restore-GuardProxy -Key $key }
                                }
                            }
                            finally { Exit-Lock $lk }
                        }
                        # 每 4 轮（约 2 分钟）或上轮刚发现中继退化时，做一次低开销中性+Codex传输层健康探测（不持锁执行网络 IO）
                        if (($round % 4 -eq 2 -or $relaySlowCount -gt 0) -and -not (Test-StopRequested)) {
                            $rh = Test-RelayHealth
                            if ($rh.Aborted -or (Test-StopRequested)) { break }
                            if ($rh.Healthy) {
                                if ($relaySlowCount -gt 0) { L ('中继业务健康恢复：' + $rh.Summary) }
                                $relaySlowCount = 0
                            } else {
                                $relaySlowCount++
                                L ("[WARN] 出口身份正常但中继业务/境外探测异常第 $relaySlowCount 轮：" + $rh.Summary)
                                if ($relaySlowCount -ge 2 -and ((Get-Date) - $lastSlowReconnect).TotalSeconds -ge 300 -and ((Get-Date) - $lastReconnect).TotalSeconds -ge 120) {
                                    $lk = Enter-Lock 0
                                    if ($lk) {
                                        try {
                                            if (-not (Test-BlockedSsid (Get-Ssid)) -and -not (Test-StopRequested)) {
                                                L '中继业务探测连续异常 -> mullvad reconnect（超时 10s，冷却 300s）'
                                                $lastSlowReconnect = Get-Date
                                                $lastReconnect = $lastSlowReconnect
                                                $relaySlowCount = $round = 0
                                                $result = Invoke-GuardCli 'reconnect'
                                                if ($result.Code -ne 0) { L ('[WARN] 慢中继重连失败 rc=' + $result.Code) }
                                            }
                                        } finally { Exit-Lock $lk }
                                    }
                                }
                            }
                        }
                    } else {
                        $mainOnlyFailures = $relaySlowCount = 0
                        $dataFailures++
                        $round = 0
                        L "[WARN] Mullvad 显示 Connected，数据面连续失败 $dataFailures 轮"
                        if ($dataFailures -ge 2 -and ((Get-Date) - $lastReconnect).TotalSeconds -ge 120) {
                            $lk = Enter-Lock 0
                            if ($lk) {
                                try {
                                    if (-not (Test-BlockedSsid (Get-Ssid)) -and -not (Test-StopRequested)) {
                                        L '数据面连续失败 -> mullvad reconnect（超时 10s，冷却 120s）'
                                        $lastReconnect = Get-Date
                                        $dataFailures = $round = 0
                                        $result = Invoke-GuardCli 'reconnect'
                                        if ($result.Code -ne 0) { L ('[WARN] 重连失败 rc=' + $result.Code) }
                                    }
                                } finally { Exit-Lock $lk }
                            }
                        }
                    }
                } else {
                    $dataFailures = $mainOnlyFailures = $relaySlowCount = $round = 0
                    if ($rc -eq 0 -and $stText -match '^(Disconnected|Disconnecting|Connecting|Blocked)(?:\s|$)') {
                        if ($pe -eq 1 -and $Matches[1] -in @('Disconnected','Blocked')) {
                            Set-ItemProperty -Path $key -Name ProxyEnable -Value 0 -Type DWord
                            L 'Mullvad 断开或阻断 -> 关闭系统代理'
                        }
                        $lk = Enter-Lock 0
                        if ($lk) {
                            try { Restore-GuardDns } finally { Exit-Lock $lk }
                        }
                    } else { L "[WARN] mullvad status 异常、空输出或未知状态（rc=$rc），本轮保持 DNS 不变" }
                }
            }
        } catch {
            $deadCount = $dataFailures = $mainOnlyFailures = $relaySlowCount = $round = 0
            L ('巡检异常：' + $_.Exception.Message)
        }
        if (-not (Wait-Tick 30)) { L '收到停止标记（等待期间）-> 退出'; break }
    }
} finally {
    if ($haveGuardLock) {
        try {
            # 只清理本进程的身份记录，避免误删其他实例写入的文件。
            if (Test-Path -LiteralPath $IdentFile) {
                $me = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $IdentFile -Raw -Encoding UTF8 -ErrorAction Stop) -ErrorAction Stop
                if ([int]$me.pid -eq $PID -and $me.created -eq $myStart -and $me.root -ieq $Root) {
                    Remove-Item -LiteralPath $IdentFile -Force -ErrorAction Stop
                }
            }
        } catch { L ('[WARN] 清理身份文件失败：' + $_.Exception.Message) }
        finally { Exit-Lock $GuardMutex }
        L '守夜人退出'
    } else {
        try { $GuardMutex.Dispose() } catch { }
    }
}
