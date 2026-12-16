<#
.SYNOPSIS
  列出本机国内软件（微信/QQ/网易云/网盘/券商/远控…）的主程序路径，
  用于 Mullvad 客户端自带的 Split tunneling（按"应用"排除，走本地宽带直连）。

.DESCRIPTION
  Mullvad 官方分流只支持"按应用排除"，不支持按网站/IP。微信、QQ、网易云、迅雷、
  网盘、券商、网银控件这些只该走国内线路的程序，加进
  Mullvad -> Settings -> Split tunneling 的排除列表即可直连。
  本脚本把散布在 C:\ / D:\ 各处的真实 exe 路径挖出来并排序，省得手工翻目录。

.EXAMPLE
  .\Get-CnAppList.ps1
  .\Get-CnAppList.ps1 -IncludeRunning -All -OpenFolder
#>
[CmdletBinding()]
param(
    [string]$OutFile = '',
    [switch]$IncludeRunning,
    [switch]$All,
    [switch]$OpenFolder
)

$ErrorActionPreference = 'SilentlyContinue'
if (-not $OutFile) { $OutFile = Join-Path $PSScriptRoot 'cn-apps.txt' }

# 软件 -> 匹配关键字（中文用于匹配显示名，含点/拉丁字母的用于匹配 exe 名，小写比较）
$known = [ordered]@{
    '微信'           = @('微信', 'weixin.exe', 'wechat.exe')
    'DeepSeek Harness' = @('DeepSeek Harness', 'deepseek harness.exe')
    'QQ'             = @('QQ', 'qq.exe', 'qqnt')
    'TIM'            = @('TIM', 'tim.exe')
    '企业微信'       = @('企业微信', 'wxwork.exe', 'wxwork')
    '钉钉'           = @('钉钉', 'dingtalk.exe', 'dingtalk')
    '飞书'           = @('飞书', 'feishu.exe', 'lark.exe')
    '腾讯会议'       = @('腾讯会议', 'wemeetapp.exe', 'wemeet')
    'WPS Office'     = @('WPS', 'wps.exe', 'et.exe', 'wpp.exe')
    '网易云音乐'     = @('网易云音乐', 'cloudmusic.exe')
    'QQ音乐'         = @('QQ音乐', 'qqmusic.exe')
    '酷狗音乐'       = @('酷狗', 'kugou.exe')
    '迅雷'           = @('迅雷', 'thunder.exe')
    '百度网盘'       = @('百度网盘', 'baidunetdisk.exe')
    '阿里云盘'       = @('阿里云盘', 'adrive.exe', 'aliyundrive')
    '夸克网盘'       = @('夸克', 'quark.exe')
    '向日葵远控'     = @('向日葵', 'sunloginclient.exe', 'sunlogin')
    'ToDesk'         = @('ToDesk', 'todesk.exe')
    '哔哩哔哩'       = @('哔哩哔哩', '哔哩', 'bilibili.exe', 'livehime.exe')
    '抖音'           = @('抖音', 'douyin.exe')
    '剪映'           = @('剪映', 'jianyingpro.exe', 'jianying')
    '爱奇艺'         = @('爱奇艺', 'qyclient.exe', 'iqiyi')
    '腾讯视频'       = @('腾讯视频', 'qqlive.exe')
    '优酷'           = @('优酷', 'youkukclient.exe', 'youku')
    '芒果TV'         = @('芒果', 'mgtv.exe')
    '网易邮箱大师'   = @('邮箱大师', 'mailmaster.exe')
    '有道词典'       = @('有道', 'youdaodict.exe')
    '搜狗输入法'     = @('搜狗', 'sogouinput', 'sogou')
    '百度输入法'     = @('百度输入法', 'baiduime')
    '微信输入法'     = @('微信输入法', 'weixinime')
    '同花顺'         = @('同花顺', 'hexin.exe')
    '东方财富'       = @('东方财富', 'eastmoney.exe')
    '通达信'         = @('通达信', 'tdxw.exe')
    '大智慧'         = @('大智慧', 'dzh.exe')
    'Steam'          = @('Steam', 'steam.exe')
    '网易UU加速器'   = @('UU加速器', 'netease\uu', 'uu_launcher.exe', 'uu.exe')
    '华为手机助手'   = @('华为手机助手', 'hisuite.exe')
    '微信开发者工具' = @('微信开发者工具', 'wechatdevtools.exe', 'wechatwebdevtools')
    '中国银行网银'   = @('中国银行', 'bocnet')
    '建设银行网银'   = @('建设银行', 'ccbnet', 'ccb')
    '工商银行网银'   = @('工商银行', 'icbcnet', 'icbc')
    '农业银行网银'   = @('农业银行', 'abchina', 'abcnet')
    '招商银行网银'   = @('招商银行', 'cmbchina', 'cmbnet')
    '支付宝控件'     = @('支付宝', 'alipay')
}

# 噪音 exe：卸载器 / 崩溃上报 / 更新器 / 打包工具 / 游戏本体
$junk = 'unins|卸载|setup|install|update|upgrade|diffupgrade|patch|' +
        'crash|report|feedback|dump|stackwalk|quarant|' +
        'helper|bho|ffmpeg|7za|courgette|webview|node\.exe|service|' +
        'detect|taskcontainer|tray|daemon|assist|steam\+\+'

function Test-Noise($path) {
    if (-not $path) { return $true }
    $n = [IO.Path]::GetFileName($path).ToLower()
    if ($n -match $junk) { return $true }
    if ($path -match '\\steamapps\\|\\common\\|\\workshop\\') { return $true }
    return $false
}

function Get-AsciiKeys($keys) { @($keys | Where-Object { $_ -match '^[\x20-\x7e]+$' }) }

# ---------- 1. 已安装程序（注册表） ----------
$installed = foreach ($r in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    Get-ItemProperty $r | Where-Object { $_.DisplayName } | ForEach-Object {
        [pscustomobject]@{ Name = $_.DisplayName; Loc = $_.InstallLocation; Icon = $_.DisplayIcon }
    }
}
$installed = $installed | Sort-Object Name -Unique

# ---------- 2. 从目录/图标里挑 exe 并按相关性排序 ----------
function Get-AppExes($dir, $icon, $asciiKeys) {
    $pool = New-Object System.Collections.Generic.List[string]
    if ($icon) {
        $ie = ($icon.Trim('"') -replace ',\d+$', '')
        if ($ie -match '\.exe$' -and (Test-Path $ie) -and -not (Test-Noise $ie)) { $pool.Add($ie) }
    }
    if ($dir -and (Test-Path $dir)) {
        Get-ChildItem -LiteralPath $dir -Filter '*.exe' -Recurse -Depth 2 -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -gt 300KB -and -not (Test-Noise $_.FullName) } |
            ForEach-Object { $pool.Add($_.FullName) }
    }
    $ranked = foreach ($p in ($pool | Sort-Object -Unique)) {
        $name = [IO.Path]::GetFileName($p).ToLower()
        $score = 0
        foreach ($kw in $asciiKeys) { if ($name -like "*$kw*") { $score += 100 } }
        if ($name -match $junk) { $score -= 80 }
        if ((Split-Path $p -Parent) -eq $dir) { $score += 30 }
        $score -= ([regex]::Matches($p, '\\')).Count
        [pscustomobject]@{ Path = $p; Score = $score }
    }
    $ranked | Sort-Object Score -Descending | Select-Object -ExpandProperty Path
}

function Get-ExeScore($exe, $asciiKeys) {
    $n = [IO.Path]::GetFileName($exe).ToLower()
    $s = 0
    foreach ($kw in $asciiKeys) { if ($n -like "*$kw*") { $s += 100 } }
    if ($n -match $junk) { $s -= 80 }
    $s - ([regex]::Matches($exe, '\\')).Count
}

# ---------- 3. 匹配注册表 ----------
$hits = New-Object System.Collections.Generic.List[object]
foreach ($app in $installed) {
    $hay = (@($app.Name, $app.Loc, $app.Icon) -join ' ').ToLower()
    foreach ($cn in $known.Keys) {
        $matched = $false
        foreach ($kw in $known[$cn]) { if ($hay -like "*$($kw.ToLower())*") { $matched = $true; break } }
        if (-not $matched) { continue }
        $exes = @(Get-AppExes $app.Loc $app.Icon (Get-AsciiKeys $known[$cn]))
        if ($exes.Count -gt 0) {
            $hits.Add([pscustomobject]@{ Group = $cn; App = $app.Name; Dir = $app.Loc; Exes = $exes })
        }
        break
    }
}

# ---------- 4. 注册表没记路径的，去常见安装根目录按文件夹名捞 ----------
$have = @{}
foreach ($h in $hits) { $have[$h.Group] = $true }
$roots = @("$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:LOCALAPPDATA\Programs", "$env:APPDATA", 'D:\', 'C:\', 'E:\')
foreach ($cn in $known.Keys) {
    if ($have.ContainsKey($cn)) { continue }
    foreach ($kw in (Get-AsciiKeys $known[$cn])) {
        if ($kw -notmatch '^[a-z0-9\+]+$') { continue }
        foreach ($root in $roots) {
            if (-not (Test-Path $root)) { continue }
            $dir = Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name.ToLower() -like "*$kw*" } | Select-Object -First 1
            if ($dir) {
                $exes = @(Get-AppExes $dir.FullName $null (Get-AsciiKeys $known[$cn]))
                if ($exes.Count -gt 0) {
                    $hits.Add([pscustomobject]@{ Group = $cn; App = $dir.Name; Dir = $dir.FullName; Exes = $exes })
                    $have[$cn] = $true
                    break
                }
            }
        }
        if ($have.ContainsKey($cn)) { break }
    }
}

# ---------- 5. 运行中的进程补漏 ----------
if ($IncludeRunning) {
    $seen = @{}
    foreach ($h in $hits) { foreach ($e in $h.Exes) { $seen[$e.ToLower()] = $true } }
    foreach ($pr in (Get-Process | Where-Object { $_.Path })) {
        $procPath = $pr.Path
        if ($seen.ContainsKey($procPath.ToLower())) { continue }
        $lp = $procPath.ToLower(); $pn = $pr.ProcessName.ToLower()
        if ($pn -match $junk) { continue }
        foreach ($cn in $known.Keys) {
            $matched = $false
            foreach ($kw in $known[$cn]) {
                $k = $kw.ToLower()
                if ($lp -like "*$k*" -or $pn -eq ($k -replace '\.exe$', '')) { $matched = $true; break }
            }
            if (-not $matched) { continue }
            if (-not $have.ContainsKey($cn)) {
                $hits.Add([pscustomobject]@{ Group = $cn; App = "$($pr.ProcessName)(运行中)"; Dir = (Split-Path $procPath -Parent); Exes = @($procPath) })
                $have[$cn] = $true
            }
            $seen[$procPath.ToLower()] = $true
            break
        }
    }
}

# ---------- 6. 汇总输出 ----------
$byGroup = [ordered]@{}
foreach ($h in $hits) {
    $good = @($h.Exes | Where-Object { -not (Test-Noise $_) })
    # 名字必须和软件对得上，避免把目录里顺手的 msedge_proxy.exe 之类当成主程序
    $ascii = Get-AsciiKeys $known[$h.Group]
    if ($ascii.Count -gt 0 -and $good.Count -gt 0) {
        $good = @($good | Where-Object {
                $n = [IO.Path]::GetFileName($_).ToLower()
                @($ascii | Where-Object { $n.Contains($_.ToLower()) }).Count -gt 0
            })
    }
    if ($good.Count -eq 0) { continue }
    if (-not $byGroup.Contains($h.Group)) { $byGroup[$h.Group] = New-Object System.Collections.Generic.List[string] }
    foreach ($e in $good) { if (-not $byGroup[$h.Group].Contains($e)) { $byGroup[$h.Group].Add($e) } }
}

$primary = @()
foreach ($g in $byGroup.Keys) {
    $keys = Get-AsciiKeys $known[$g]
    $top = $byGroup[$g] | Sort-Object @{Expression = { Get-ExeScore $_ $keys }; Descending = $true } | Select-Object -First 1
    if ($top) { $primary += $top }
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# 国内软件清单  $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$lines.Add('# 用法：Mullvad VPN -> Settings -> Split tunneling -> 打开开关 -> Add application')
$lines.Add('#       逐个添加下面的 exe，一次一个。先加「主程序」那一批就够用。')
$lines.Add('')
$lines.Add("## 主程序（$($primary.Count) 个，建议全加）")
foreach ($e in ($primary | Sort-Object)) { $lines.Add($e) }
$lines.Add('')
$lines.Add('## 按软件分组（含附属 exe，需要更彻底隔离时再加）')
foreach ($g in $byGroup.Keys) {
    $lines.Add('')
    $lines.Add("### $g")
    $take = if ($All) { $byGroup[$g] } else { $byGroup[$g] | Select-Object -First 3 }
    foreach ($e in $take) { $lines.Add("    $e") }
}
[IO.File]::WriteAllLines($OutFile, $lines, (New-Object Text.UTF8Encoding($false)))

Write-Host "命中 $($byGroup.Count) 个软件 / 主程序 $($primary.Count) 个" -ForegroundColor Green
foreach ($g in $byGroup.Keys) {
    $keys = Get-AsciiKeys $known[$g]
    $top = $byGroup[$g] | Sort-Object @{Expression = { Get-ExeScore $_ $keys }; Descending = $true } | Select-Object -First 1
    Write-Host ("  {0,-12} {1}" -f $g, (Split-Path $top -Leaf)) -ForegroundColor Cyan
}
Write-Host "清单已写入 $OutFile" -ForegroundColor Yellow
if ($OpenFolder) { Start-Process explorer.exe "/select,`"$OutFile`"" }
