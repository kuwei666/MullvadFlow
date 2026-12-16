#requires -Version 5.1
# Mullvad 智能分流 · 兜底恢复：DNS 还原与主脚本同一套逻辑
# auto -> ResetServerAddresses，manual -> 写回列表，注册表读回成功且无残留 127.0.0.1 才删备份；失败 exit 1 并保留备份
param([switch]$DnsOnly, [switch]$KeepBackup)
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogDir = Join-Path $Root 'logs'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$LogFile = Join-Path $LogDir 'failsafe.log'
function L([string]$m) { Add-Content -Path $LogFile -Value ('[' + (Get-Date -Format 'MM-dd HH:mm:ss') + '] ' + $m) -Encoding UTF8 }

# 优先用稳定的 GUID，其次用精确名称。旧索引可能已经分配给其他网卡。
function Resolve-BackupAdapter($entry) {
    $guid = [string]$entry.Guid
    if ([string]::IsNullOrWhiteSpace($guid)) { $guid = [string]$entry.InterfaceGuid }
    if (-not [string]::IsNullOrWhiteSpace($guid)) {
        $ad = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceGuid -ieq $guid } | Select-Object -First 1
        if ($ad) { return $ad }
    }

    $alias = [string](@($entry.Alias) | Where-Object { $_ } | Select-Object -First 1)
    if ($alias) {
        $ad = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ieq $alias } | Select-Object -First 1
        if ($ad) { return $ad }
    }
    if ($entry.Index -gt 0) {
        $ad = Get-NetAdapter -InterfaceIndex $entry.Index -ErrorAction SilentlyContinue
        if ($ad -and (-not $alias -or $ad.Name -ieq $alias)) { return $ad }
    }
    return $null
}

# 读网卡注册表 IPv4 NameServer：区分"读成功且为空"与"读失败"
function Read-NsReg($ad) {
    try {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $ad.InterfaceGuid
        $v = (Get-ItemProperty -Path $p -Name NameServer -ErrorAction Stop).NameServer
        return [pscustomobject]@{ Read = $true; Value = [string]$v }
    } catch { return [pscustomobject]@{ Read = $false; Value = '' } }
}

$DnsBackup = Join-Path $Root 'state\dns-backup.json'

if (-not $DnsOnly) {
    Start-Sleep -Seconds 20
    $expectedMain = Join-Path $Root 'core\mihomo.exe'
    $running = @(Get-Process mihomo -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $expectedMain })
    if ($running.Count -gt 0) { L '内核在跑，不动设置'; exit 0 }
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $pe = (Get-ItemProperty -Path $key -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable
    $ps = (Get-ItemProperty -Path $key -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
    if ($pe -eq 1 -and $ps -eq '127.0.0.1:7890') {
        Set-ItemProperty -Path $key -Name ProxyEnable -Value 0 -Type DWord
        L '内核未运行 -> 已关闭系统代理'
    } else { L '系统代理未开启或并非本脚本设置的 127.0.0.1:7890，跳过关闭' }
}

if (-not (Test-Path $DnsBackup)) { exit 0 }
try {
    $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $DnsBackup -Raw -Encoding UTF8 -ErrorAction Stop) -ErrorAction Stop
    $b = @($parsed)
} catch { L ('DNS 备份解析失败：' + $_.Exception.Message); exit 1 }

$allOk = $true
foreach ($e in $b) {
    $ad = Resolve-BackupAdapter $e
    if (-not $ad) {
        if (@($e.Alias) -contains 'Mullvad') {
            L 'Mullvad 虚拟网卡不存在，跳过还原'
            continue
        }
        $allOk = $false
        L ('无法定位备份网卡，跳过还原：' + $e.Alias + '，原索引=' + $e.Index)
        continue
    }
    $alias = $ad.Name
    $idx = $ad.InterfaceIndex
    $mode = 'manual'
    if ($e.Mode) { $mode = [string]$e.Mode }
    $orig = @($e.DNS | Where-Object { $_ })
    try {
        if ($mode -eq 'auto' -or $orig.Count -eq 0) {
            Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $orig -ErrorAction Stop
        }
        Start-Sleep -Milliseconds 500
        $now = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
        $reg = Read-NsReg -ad $ad
        if (-not $reg.Read) { throw ('注册表 NameServer 读取失败：' + $alias) }
        $regNs = $reg.Value
        $ok = $false
        if ($mode -eq 'auto' -or $orig.Count -eq 0) { $ok = [string]::IsNullOrWhiteSpace($regNs) }
        else {
            $want = (@($orig | ForEach-Object { ([string]$_).Trim() }) -join ',')
            $ok = ((([string]$regNs).Trim() -replace ' ', '') -eq $want)
        }
        if (-not $ok -and ($mode -eq 'auto' -or $orig.Count -eq 0)) {
            # Reset 无效的兜底：隧道写回客户端自己的地址，其他网卡退回 DHCP；netsh 必须查退出码
            if ($alias -ieq 'Mullvad') {
                Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('10.64.0.1') -ErrorAction Stop
            } else {
                $nl = (& netsh.exe interface ip set dns ("name=" + $alias) source=dhcp 2>&1 | Out-String)
                if ($LASTEXITCODE -ne 0) { throw ('netsh 退回 DHCP 失败 rc=' + $LASTEXITCODE + '：' + $nl.Trim()) }
            }
            Start-Sleep -Milliseconds 500
            $now = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            $reg = Read-NsReg -ad $ad
            if (-not $reg.Read) { throw ('兜底后注册表 NameServer 读取失败：' + $alias) }
            if ($alias -ieq 'Mullvad') { $ok = $reg.Value.Trim() -eq '10.64.0.1' }
            else { $ok = [string]::IsNullOrWhiteSpace($reg.Value) }
        }
        if ($ok) { L ('DNS ' + $alias + ' 已还原（' + $mode + '：' + ($now -join ',') + '）') }
        else { $allOk = $false; L ('DNS ' + $alias + ' 还原后读回不一致：' + ($now -join ',')) }
    } catch { $allOk = $false; L ('DNS ' + $alias + ' 还原失败：' + $_.Exception.Message) }
}

# 清扫只针对本次备份覆盖的网卡
foreach ($e in $b) {
    $ad = Resolve-BackupAdapter $e
    if (-not $ad) { continue }
    $idx = $ad.InterfaceIndex
    $cur = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
    if ($cur -contains '127.0.0.1') {
        try {
            if ($ad.Name -ieq 'Mullvad') { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('10.64.0.1') -ErrorAction Stop }
            else {
                $nl = (& netsh.exe interface ip set dns ("name=" + $ad.Name) source=dhcp 2>&1 | Out-String)
                if ($LASTEXITCODE -ne 0) { throw ('netsh rc=' + $LASTEXITCODE + '：' + $nl.Trim()) }
            }
            Start-Sleep -Milliseconds 400
            $after = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            if ($after -contains '127.0.0.1') { throw '读回仍是 127.0.0.1' }
            $reg = Read-NsReg -ad $ad
            if (-not $reg.Read) { throw '清扫后注册表 NameServer 读取失败' }
            if ($ad.Name -ieq 'Mullvad') {
                if ($reg.Value.Trim() -ne '10.64.0.1') { throw '清扫后隧道 DNS 读回不一致' }
            } elseif (-not [string]::IsNullOrWhiteSpace($reg.Value)) { throw '清扫后 DNS 未恢复自动' }
            L ('DNS ' + $ad.Name + ' 遗留 127.0.0.1 -> 已清扫并核对注册表')
        } catch { $allOk = $false; L ('DNS ' + $ad.Name + ' 清扫失败：' + $_.Exception.Message) }
    }
}
ipconfig /flushdns | Out-Null
if ($KeepBackup -and $allOk) {
    # 断连或重连时防火墙可能暂时阻断解析，临时还原以网卡写回和注册表读回为准。
    L ('DNS 临时还原完成，保留备份供重连使用，已执行 ipconfig /flushdns，rc=' + $LASTEXITCODE)
    exit 0
}
if ($allOk) {
    Remove-Item $DnsBackup -Force -ErrorAction SilentlyContinue
    L 'DNS 备份已清理'
    exit 0
}
L 'DNS 未完全还原 -> 保留备份供下次重试'
exit 1
