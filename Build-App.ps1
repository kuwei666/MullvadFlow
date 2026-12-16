#requires -Version 5.1
<#
.SYNOPSIS
  使用 Windows 自带 .NET Framework 4.x 编译器，一键编译 MullvadFlow 桌面端与辅助 DLL（无需安装 Visual Studio / .NET SDK）。

.EXAMPLE
  .\Build-App.ps1
  .\Build-App.ps1 -CreateShortcut
#>
[CmdletBinding()]
param(
    [switch]$CreateShortcut
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }

$csc = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $csc) {
    throw '找不到 Windows 内置 .NET Framework 4.0 编译器（csc.exe）'
}

Write-Host ''
Write-Host '== MullvadFlow 本地源码编译 ==' -ForegroundColor Cyan
Write-Host "  编译器: $csc" -ForegroundColor DarkGray

# 1. 编译 lib\W.K.dll（提权上下文下安全回退调用 mullvad.exe 所需的最小 Win32 P/Invoke）
$wkSrc = Join-Path $Root 'lib\W.K.cs'
$wkDll = Join-Path $Root 'lib\W.K.dll'
if (Test-Path $wkSrc) {
    $out1 = (& $csc /nologo /target:library /optimize+ /utf8output /codepage:65001 "/out:$wkDll" $wkSrc 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "编译 lib\W.K.dll 失败：`n$out1" }
    Write-Host "  [OK] 已编译 lib\W.K.dll" -ForegroundColor Green
}

# 2. 编译 app\MullvadFlow.exe（WinForms 桌面控制面板）
$appSrc = Join-Path $Root 'app\MullvadFlow.cs'
$appExe = Join-Path $Root 'app\MullvadFlow.exe'
$ico    = Join-Path $Root 'app\mullvad.ico'
$args = @(
    '/nologo',
    '/target:winexe',
    '/optimize+',
    '/utf8output',
    '/codepage:65001',
    "/out:$appExe",
    '/r:System.dll',
    '/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll',
    '/r:System.ServiceProcess.dll'
)
if (Test-Path $ico) { $args += "/win32icon:$ico" }
$args += $appSrc

$out2 = (& $csc @args 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw "编译 app\MullvadFlow.exe 失败：`n$out2" }
Write-Host "  [OK] 已编译 app\MullvadFlow.exe" -ForegroundColor Green

# 3. 可选：在桌面创建快捷方式
if ($CreateShortcut) {
    $desk = [Environment]::GetFolderPath('Desktop')
    $lnkPath = Join-Path $desk 'MullvadFlow.lnk'
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($lnkPath)
    $sc.TargetPath = $appExe
    $sc.WorkingDirectory = $Root
    if (Test-Path $ico) { $sc.IconLocation = $ico }
    $sc.Description = 'MullvadFlow — Mullvad VPN Windows 智能分流'
    $sc.Save()
    Write-Host "  [OK] 已创建桌面快捷方式：$lnkPath" -ForegroundColor Green
}

Write-Host ''
Write-Host "编译完成！可直接双击 app\MullvadFlow.exe 启动桌面控制面板。" -ForegroundColor Cyan
