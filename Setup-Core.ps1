#requires -Version 5.1
<#
.SYNOPSIS
  一键下载 MullvadFlow 所需的 Mihomo 内核与 GeoIP/GeoSite 规则库。

.DESCRIPTION
  从 MetaCubeX 官方 GitHub Releases 下载 Windows amd64 版 mihomo.exe（并复制一份为
  core\mihomo-bridge.exe），以及最新版 GeoIP.dat 与 GeoSite.dat，放到 core\ 目录。
  如需通过自定义代理或镜像下载，可传 -Proxy 或 -MirrorPrefix 参数。

.EXAMPLE
  .\Setup-Core.ps1
  .\Setup-Core.ps1 -Proxy http://127.0.0.1:7890
  .\Setup-Core.ps1 -MihomoVersion v1.19.10
#>
[CmdletBinding()]
param(
    [string]$MihomoVersion = 'latest',
    [string]$Proxy = '',
    [string]$MirrorPrefix = '',
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root = $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }
$CoreDir = Join-Path $Root 'core'
$BridgeData = Join-Path $CoreDir 'data-bridge'
New-Item -ItemType Directory -Path $CoreDir -Force | Out-Null
New-Item -ItemType Directory -Path $BridgeData -Force | Out-Null

function Invoke-Download {
    param([string]$Url, [string]$OutFile)
    $finalUrl = if ($MirrorPrefix) { ($MirrorPrefix.TrimEnd('/') + '/' + $Url) } else { $Url }
    Write-Host "  下载: $finalUrl" -ForegroundColor DarkGray
    $irmParams = @{ Uri = $finalUrl; OutFile = $OutFile; UseBasicParsing = $true; TimeoutSec = 120 }
    if ($Proxy) { $irmParams['Proxy'] = $Proxy }
    Invoke-WebRequest @irmParams
}

function Invoke-ApiJson {
    param([string]$Url)
    $irmParams = @{
        Uri = $Url
        Headers = @{ 'User-Agent' = 'MullvadFlow-Setup' }
        UseBasicParsing = $true
        TimeoutSec = 30
    }
    if ($Proxy) { $irmParams['Proxy'] = $Proxy }
    return Invoke-RestMethod @irmParams
}

Write-Host ''
Write-Host '== MullvadFlow 内核与规则库下载 ==' -ForegroundColor Cyan

# 1. 下载 Mihomo Windows amd64
$exeMain = Join-Path $CoreDir 'mihomo.exe'
$exeBridge = Join-Path $CoreDir 'mihomo-bridge.exe'
if ($Force -or -not (Test-Path $exeMain) -or -not (Test-Path $exeBridge)) {
    Write-Host '[1/2] 获取 MetaCubeX/mihomo Windows amd64 发布信息...' -ForegroundColor Cyan
    $apiUrl = if ($MihomoVersion -eq 'latest') {
        'https://api.github.com/repos/MetaCubeX/mihomo/releases/latest'
    } else {
        "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/$MihomoVersion"
    }
    $rel = Invoke-ApiJson -Url $apiUrl
    $tag = [string]$rel.tag_name
    # 优先选 compatible / 普通 amd64 zip（兼容性最广，不挑 AVX2/v3 CPU 指令集）
    $asset = $rel.assets | Where-Object { $_.name -match '^mihomo-windows-amd64-compatible-.*\.zip$' } | Select-Object -First 1
    if (-not $asset) {
        $asset = $rel.assets | Where-Object { $_.name -match '^mihomo-windows-amd64-v\d+\..*\.zip$' -and $_.name -notmatch 'go\d+' } | Select-Object -First 1
    }
    if (-not $asset) {
        $asset = $rel.assets | Where-Object { $_.name -match '^mihomo-windows-amd64.*\.zip$' } | Select-Object -First 1
    }
    if (-not $asset) { throw "未在 Release ($tag) 中找到 windows-amd64 zip 包" }

    $tmpDir = Join-Path $env:TEMP ('mullvadflow-setup-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $zipPath = Join-Path $tmpDir $asset.name
        Invoke-Download -Url $asset.browser_download_url -OutFile $zipPath
        Expand-Archive -LiteralPath $zipPath -DestinationPath $tmpDir -Force
        $foundExe = Get-ChildItem -LiteralPath $tmpDir -Filter '*.exe' -Recurse | Select-Object -First 1
        if (-not $foundExe) { throw '解压后未找到 mihomo 可执行文件' }
        Copy-Item -LiteralPath $foundExe.FullName -Destination $exeMain -Force
        Copy-Item -LiteralPath $foundExe.FullName -Destination $exeBridge -Force
        Write-Host "  [OK] 已安装 mihomo $tag -> core\mihomo.exe & core\mihomo-bridge.exe" -ForegroundColor Green
    } finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    Write-Host '  [OK] core\mihomo.exe 与 core\mihomo-bridge.exe 已存在（加 -Force 可重新下载）' -ForegroundColor Green
}

# 2. 下载 GeoIP.dat 与 GeoSite.dat
Write-Host '[2/2] 检查 GeoIP.dat 与 GeoSite.dat...' -ForegroundColor Cyan
$geoFiles = @(
    @{ Name = 'GeoIP.dat';   Url = 'https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.dat' },
    @{ Name = 'GeoSite.dat'; Url = 'https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat' }
)
foreach ($g in $geoFiles) {
    $target = Join-Path $CoreDir $g.Name
    if ($Force -or -not (Test-Path $target)) {
        Invoke-Download -Url $g.Url -OutFile $target
        $kb = [math]::Round((Get-Item $target).Length / 1KB, 0)
        if ($kb -lt 100) { throw "$($g.Name) 文件过小（${kb} KB），可能下载失败" }
        Write-Host "  [OK] 已下载 core\$($g.Name) (${kb} KB)" -ForegroundColor Green
    } else {
        Write-Host "  [OK] core\$($g.Name) 已存在（加 -Force 可更新）" -ForegroundColor Green
    }
}

Write-Host ''
Write-Host '[3/3] 语法预检 core\config.yaml 与 core\bridge.yaml...' -ForegroundColor Cyan
$t1 = (& $exeMain -d $CoreDir -f (Join-Path $CoreDir 'config.yaml') -t 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $t1 -notmatch 'test is successful') { throw "主配置预检失败：$t1" }
$t2 = (& $exeBridge -d $BridgeData -f (Join-Path $CoreDir 'bridge.yaml') -t 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $t2 -notmatch 'test is successful') { throw "桥配置预检失败：$t2" }
Write-Host '  [OK] 两份配置文件预检通过' -ForegroundColor Green
Write-Host ''
Write-Host '内核与规则库就绪！接下来可运行 .\Build-App.ps1 编译桌面端，或直接运行 .\Start-MullvadSmart.ps1 启动分流。' -ForegroundColor Cyan
