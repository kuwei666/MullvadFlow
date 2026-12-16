#requires -Version 5.1
<#
    Clear-Cache.ps1  ·  MullvadFlow 运行期垃圾清理

    清什么：
      1) logs\*.log / *.err.log   超过 -MaxLogKB 的，只保留尾部（mihomo 是追加写、无轮转）
      2) logs\start-xxxxxx.log / stop-*.log / setup-*.log   只留最近 -KeepStartLogs 个
      3) core\cache.db[(-shm|-wal|-journal)]   mihomo 的 fake-ip 缓存，停机后可整份删，下次自建
      4) 整个目录下 *.tmp / *.dmp / *.etl   残留临时件与崩溃转储

    永远不碰：*.exe *.dll *.dat *.mmdb *.yaml *.yml *.json *.txt *.md *.ps1 *.cs *.png *.ico
             （config.yaml / bridge.yaml / 内核 / geo 数据 / 源码都在保护名单里）

    用法：
      .\Clear-Cache.ps1 -DryRun     只报告，不删
      .\Clear-Cache.ps1             正常清理（停机后跑）
      .\Clear-Cache.ps1 -StartupTrim  启动前轻量模式：只截尾日志，不删 cache.db
      .\Clear-Cache.ps1 -KeepCache    保留 cache.db
      .\Clear-Cache.ps1 -Quiet        只输出一行结果
#>
[CmdletBinding()]
param(
    [string]$Root = '',
    [int]$MaxLogKB = 512,
    [int]$KeepStartLogs = 3,
    [switch]$KeepCache,
    [switch]$StartupTrim,
    [switch]$DryRun,
    [switch]$Quiet
)

$ErrorActionPreference = 'SilentlyContinue'

if (-not $Root) { $Root = $PSScriptRoot }
if (-not $Root) { $Root = (Get-Location).Path }
$Root = [IO.Path]::GetFullPath($Root)

$LogDir   = Join-Path $Root 'logs'
$CoreDir  = Join-Path $Root 'core'
$SelfLog  = Join-Path $LogDir 'cleanup.log'
$SelfMax  = 64KB

$script:Freed   = [int64]0
$script:Actions = New-Object System.Collections.ArrayList

function Say {
    param([string]$m, [string]$c = 'Gray')
    if (-not $Quiet) { Write-Host $m -ForegroundColor $c }
}

function Note {
    param([string]$m)
    [void]$script:Actions.Add($m)
    Say "  · $m" 'DarkGray'
}

function Get-MB { param([int64]$b) '{0:N2} MB' -f ($b / 1MB) }

# ---------------------------------------------------------------------------
# 0) 现状
# ---------------------------------------------------------------------------
$beforeFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue)
$beforeBytes = [int64](($beforeFiles | Measure-Object -Property Length -Sum).Sum)

if (-not $Quiet) {
    Say ''
    Say '== MullvadFlow 缓存/日志清理 ==' 'Cyan'
    Say ("  目录 : $Root")
    Say ("  现状 : {0} 个文件 / {1}" -f $beforeFiles.Count, (Get-MB $beforeBytes))
    $logSum = @(Get-ChildItem -LiteralPath $LogDir -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum)
    Say ("  日志 : {0} 个 / {1}" -f $logSum.Count, (Get-MB ([int64]$logSum.Sum)))
    $cachePath = Join-Path $CoreDir 'cache.db'
    if (Test-Path -LiteralPath $cachePath) {
        Say ("  缓存 : core\cache.db {0:N0} KB" -f ((Get-Item -LiteralPath $cachePath).Length / 1KB))
    } else {
        Say  '  缓存 : core\cache.db 不存在'
    }
    Say ''
}

# ---------------------------------------------------------------------------
# 1) 截尾超限日志（保留尾部，不删内容）
# ---------------------------------------------------------------------------
$script:Trimmed = 0
# 注意：-LiteralPath 与 -Include 一起用会被忽略（会把所有文件都选进来），这里先列全量再按扩展名过滤
$protectedExt = @('.exe', '.dll', '.dat', '.mmdb', '.db', '.db-wal', '.db-shm', '.yaml', '.yml',
                  '.json', '.txt', '.md', '.ps1', '.cs', '.png', '.jpg', '.ico', '.zip', '.7z', '.gz')

$logFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Extension.ToLower() -eq '.log' -and
        $_.Name -ne 'cleanup.log' -and
        $_.FullName -ne $SelfLog -and
        ($protectedExt -notcontains $_.Extension.ToLower())
    })

foreach ($f in $logFiles) {
    # 双保险：只允许真正意义上的文本日志
    if ($f.Extension.ToLower() -ne '.log') { continue }
    if ($f.DirectoryName -and $f.DirectoryName.TrimEnd('\') -ieq $CoreDir.TrimEnd('\') -and $f.Name -ne 'mihomo.log') { continue }
    $limit = [int64]$MaxLogKB * 1KB
    if ($f.Length -le $limit) { continue }
    $cut = [int64]$f.Length - $limit
    $rel = $f.FullName.Substring($Root.Length).TrimStart('\')

    if ($DryRun) {
        Note ("[预演] {0}：{1:N0} KB -> 保留尾部 {2} KB" -f $rel, ($f.Length / 1KB), $MaxLogKB)
        continue
    }
    try {
        $bytes = New-Object byte[] ([int]$limit)
        $fs = [IO.File]::Open($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            [void]$fs.Seek(-$limit, [IO.SeekOrigin]::End)
            $got = 0
            while ($got -lt $limit) {
                $n = $fs.Read($bytes, $got, [int]$limit - $got)
                if ($n -le 0) { break }
                $got += $n
            }
        } finally { $fs.Dispose() }

        if ($got -le 0) { continue }
        $out = New-Object byte[] ([int]$got)
        [Array]::Copy($bytes, 0, $out, 0, $got)
        $tmp = "$($f.FullName).trim"
        [IO.File]::WriteAllBytes($tmp, $out)
        Move-Item -LiteralPath $tmp -Destination $f.FullName -Force -ErrorAction Stop
        $script:Freed += $cut
        $script:Trimmed++
        Note ("截尾 {0}：{1:N0} KB -> {2} KB" -f $rel, ($f.Length / 1KB), $MaxLogKB)
    } catch {
        Note ("跳过 {0}（被占用：{1}）" -f $rel, $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# 2) 只留最近 N 个 start/stop/setup 日志
# ---------------------------------------------------------------------------
$runLogs = @(Get-ChildItem -LiteralPath $LogDir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^(start|stop|setup)-\d+\.log$' } |
    Sort-Object LastWriteTime -Descending)

if ($runLogs.Count -gt $KeepStartLogs) {
    $drop = @($runLogs | Select-Object -Skip $KeepStartLogs)
    foreach ($f in $drop) {
        if ($DryRun) { Note ("[预演] 删除历史日志 {0} ({1:N0} KB)" -f $f.Name, ($f.Length / 1KB)); continue }
        try {
            $script:Freed += [int64]$f.Length
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
            Note ("删除历史日志 {0}" -f $f.Name)
        } catch { Note ("删除失败 {0}：{1}" -f $f.Name, $_.Exception.Message) }
    }
}

# ---------------------------------------------------------------------------
# 3) 停机后删 mihomo 缓存（fake-ip / 连接缓存，自建）
# ---------------------------------------------------------------------------
if (-not $StartupTrim -and -not $KeepCache) {
    $running = @(Get-Process -Name 'mihomo', 'mihomo-bridge' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        Note ("mihomo 仍在运行（PID {0}），跳过 cache.db" -f (($running | ForEach-Object { $_.Id }) -join ','))
    } else {
        foreach ($n in @('cache.db', 'cache.db-shm', 'cache.db-wal', 'cache.db-journal')) {
            $p = Join-Path $CoreDir $n
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $len = [int64](Get-Item -LiteralPath $p).Length
            if ($DryRun) { Note ("[预演] 删除 core\{0} ({1:N0} KB)" -f $n, ($len / 1KB)); continue }
            try {
                $script:Freed += $len
                Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                Note ("删除 core\{0} ({1:N0} KB)" -f $n, ($len / 1KB))
            } catch { Note ("删除失败 core\{0}：{1}" -f $n, $_.Exception.Message) }
        }
    }
}

# ---------------------------------------------------------------------------
# 4) 残留临时件 / 崩溃转储（白名单外的一个都不碰）
# ---------------------------------------------------------------------------
$junk = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.tmp', '.dmp', '.etl' -or $_.Name -like '*.log.trim' })

foreach ($f in $junk) {
    $rel = $f.FullName.Substring($Root.Length).TrimStart('\')
    if ($DryRun) { Note ("[预演] 删除临时件 {0}" -f $rel); continue }
    try {
        $script:Freed += [int64]$f.Length
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
        Note ("删除临时件 {0}" -f $rel)
    } catch { }
}

# ---------------------------------------------------------------------------
# 5) 结果 + 自身日志
# ---------------------------------------------------------------------------
$afterFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue)
$afterBytes = [int64](($afterFiles | Measure-Object -Property Length -Sum).Sum)
$delta      = $beforeBytes - $afterBytes
$mode       = if ($StartupTrim) { 'startup' } elseif ($KeepCache) { 'keepcache' } else { 'stop' }
$stamp      = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

if (-not $DryRun -and (Test-Path -LiteralPath $LogDir)) {
    try {
        $line = "{0} | mode={1} | freed={2} | {3} 条动作" -f $stamp, $mode, (Get-MB ([int64]$script:Freed)), $script:Actions.Count
        Add-Content -LiteralPath $SelfLog -Value $line -Encoding UTF8
        if ((Get-Item -LiteralPath $SelfLog).Length -gt $SelfMax) {
            $b = New-Object byte[] ([int]$SelfMax)
            $fs = [IO.File]::Open($SelfLog, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try { [void]$fs.Seek(-$SelfMax, [IO.SeekOrigin]::End); [void]$fs.Read($b, 0, [int]$SelfMax) } finally { $fs.Dispose() }
            [IO.File]::WriteAllBytes($SelfLog, $b)
        }
    } catch { }
}

if ($Quiet) {
    if ($DryRun) {
        "清理预演：{0} 个文件 / {1}，预计可回收 {2}（{3} 条动作）" -f $afterFiles.Count, (Get-MB $afterBytes), (Get-MB ([int64]$script:Freed)), $script:Actions.Count
    } else {
        "清理完成：回收 {0}，现在 {1} / {2} 个文件" -f (Get-MB ([int64]$script:Freed)), (Get-MB $afterBytes), $afterFiles.Count
    }
} else {
    Say ''
    Say '== 结果 ==' 'Cyan'
    Say ("  动作   : {0} 条" -f $script:Actions.Count)
    Say ("  回收   : {0}" -f (Get-MB ([int64]$script:Freed)))
    Say ("  现在   : {0} / {1} 个文件（净减 {2}）" -f (Get-MB $afterBytes), $afterFiles.Count, (Get-MB ([int64]$delta)))
    if ($DryRun) { Say '  注意   : 这是预演，什么都没删' 'Yellow' }
    if ($script:Actions.Count -eq 0) { Say '  结论   : 没有需要清理的东西' 'Green' }
    Say ''
}

exit 0
