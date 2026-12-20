<#
.SYNOPSIS
  自动发现本机 Steam / CS2 / Minecraft 相关主程序路径，用于 Mullvad 按应用分流直连。

.DESCRIPTION
  通用设计：不硬编码任何私人路径，便于同步到开源版 MullvadFlow。
  发现来源：
    1. Steam 注册表安装路径 + Program Files (x86)\Steam 兜底 + libraryfolders.vdf 全部游戏库
    2. CS2（AppID 730，最高优先级）的 cs2.exe 与 csgo_legacy_app.exe
    3. Steam 客户端白名单程序与 Steam Client Service 服务程序
    4. 其他 Steam 游戏主程序（每款最多 3 个，过滤卸载/安装/运行库/llama 等噪音）
    5. Minecraft Java 运行时（%APPDATA%\.minecraft\runtime）
    6. Minecraft 已知启动器 / 网易我的世界（注册表 Uninstall + 固定盘顶层目录，深度 <= 3）
  不扫描系统或共享开发 JDK；需要直连的专用 JDK 请写入 direct-apps.txt。

.PARAMETER Quiet
  安静模式：直接向管道逐行输出 去重后的完整 .exe 路径。

.PARAMETER OutFile
  将去重后的完整 .exe 路径列表写入 UTF-8 文件。

.EXAMPLE
  .\Get-GameAppList.ps1
  .\Get-GameAppList.ps1 -Quiet
  .\Get-GameAppList.ps1 -OutFile .\game-apps.txt
#>
[CmdletBinding()]
param(
    [switch]$Quiet,
    [string]$OutFile = ''
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$script:SeenPaths = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
$script:Results = New-Object 'System.Collections.Generic.List[object]'
$script:SteamRoots = New-Object 'System.Collections.Generic.List[string]'
$script:SteamRootSeen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
$script:SteamGameDirsSeen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
$script:McScanRoots = New-Object 'System.Collections.Generic.List[string]'
$script:McRootsSeen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)

# 小写匹配的垃圾/非主程序文件名正则
$script:JunkExeRegex = '(?i)unins|卸载|setup|installer|install|update|upgrade|patch|crash|report|feedback|dump|stackwalk|vcredist|vc_redist|redist|dxsetup|directx|dotnet|oalinst|prereq|llama|7za|sqlite|benchmark|diagnosis|elevate|vconsole'
# Steam 游戏中需要跳过的工具/非游戏安装目录
$script:SteamSkipInstallDirRegex = '(?i)(wallpaper_engine|steamvr|steamworks shared|redistributables|__installer|support)'
# Steam 游戏目录递归时跳过的子目录名
$script:SteamSkipSubDirRegex = '^(Redist|_CommonRedist|DirectX|DXRedist|Prerequisites|Installer|thirdparty|workshop|downloading)$'

function ConvertTo-NormalizedExePath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim()
    try { $p = [Environment]::ExpandEnvironmentVariables($p) } catch { }
    if ($p.Length -ge 2 -and $p.StartsWith('"') -and $p.EndsWith('"')) {
        $p = $p.Substring(1, $p.Length - 2)
    }
    $p = $p -replace '/', '\'
    try {
        if (-not [IO.Path]::IsPathRooted($p)) { return $null }
        $p = [IO.Path]::GetFullPath($p)
    } catch {
        return $null
    }
    if ([IO.Path]::GetExtension($p) -ine '.exe') { return $null }
    if ($p -match '(?i)mihomo') { return $null }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
    try {
        $attr = [IO.File]::GetAttributes($p)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
    } catch { return $null }
    if ($p -match '^[a-z]:\\') { $p = $p.Substring(0, 1).ToUpperInvariant() + $p.Substring(1) }
    return $p
}

function Add-GameCandidate {
    param(
        [string]$Path,
        [string]$Group,
        [string]$Label = ''
    )

    $norm = ConvertTo-NormalizedExePath -Path $Path
    if (-not $norm) { return $false }
    if ($script:SeenPaths.Add($norm)) {
        [void]$script:Results.Add([PSCustomObject]@{
            Path  = $norm
            Group = $Group
            Label = $Label
        })
        return $true
    }
    return $false
}

function Get-FilesLimited {
    param(
        [string]$Directory,
        [int]$Depth = 0,
        [int]$MaxDepth = 4,
        [string]$SkipDirRegex = ''
    )

    if ([string]::IsNullOrWhiteSpace($Directory)) { return }
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) { return }
    $items = @(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction SilentlyContinue)
    foreach ($item in $items) {
        if ($null -eq $item) { continue }
        if ($item.PSIsContainer) {
            if ($Depth -ge $MaxDepth) { continue }
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            if ($SkipDirRegex -and ($item.Name -match $SkipDirRegex)) { continue }
            Get-FilesLimited -Directory $item.FullName -Depth ($Depth + 1) -MaxDepth $MaxDepth -SkipDirRegex $SkipDirRegex
        } else {
            if ($item.Extension -ieq '.exe') { $item }
        }
    }
}

function Get-RegistryValue {
    param(
        [string]$KeyPath,
        [string]$ValueName
    )

    try {
        if (-not (Test-Path -LiteralPath $KeyPath -PathType Container)) { return $null }
        $value = Get-ItemPropertyValue -LiteralPath $KeyPath -Name $ValueName -ErrorAction Stop
        if ($null -ne $value) { return [string]$value }
    } catch { }
    return $null
}

function Add-SteamRoot {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $p = $Path.Trim().Trim('"') -replace '/', '\'
    try { $p = [IO.Path]::GetFullPath($p) } catch { return }
    if (Test-Path -LiteralPath $p -PathType Container) {
        if ($script:SteamRootSeen.Add($p)) {
            [void]$script:SteamRoots.Add($p)
        }
    }
}

function Get-SteamLibraryPathsFromVdf {
    param([string]$VdfPath)

    if (-not (Test-Path -LiteralPath $VdfPath -PathType Leaf)) { return }
    $lines = @(Get-Content -LiteralPath $VdfPath -ErrorAction SilentlyContinue)
    $depth = 0
    foreach ($line in $lines) {
        if ($null -eq $line) { continue }
        if ($line -match '^\s*"path"\s+"((?:[^"\\]|\\.)*)"') {
            # 新格式："path" "X:\\SteamLibrary"（示例）
            $p = $Matches[1].Replace('\\', '\')
            if (-not [string]::IsNullOrWhiteSpace($p)) { $p }
        } elseif ($depth -le 1 -and $line -match '^\s*"(\d+)"\s+"((?:[^"\\]|\\.)*)"') {
            # 旧格式："1" "E:\\SteamLibrary"
            $p = $Matches[2].Replace('\\', '\')
            if (-not [string]::IsNullOrWhiteSpace($p)) { $p }
        }
        $opens = ([regex]::Matches($line, '\{')).Count
        $closes = ([regex]::Matches($line, '\}')).Count
        $depth += ($opens - $closes)
    }
}

function Get-ExePathFromCommandLine {
    param([string]$CommandLine)

    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $s = $CommandLine.Trim()
    if ($s.StartsWith('"')) {
        $endQuote = $s.IndexOf('"', 1)
        if ($endQuote -gt 1) { return $s.Substring(1, $endQuote - 1) }
    }
    if ($s -match '(?i)^(.+?\.exe)(?:\s|$|,|")') {
        return $Matches[1].Trim().Trim('"')
    }
    if ($s -match '^([^\s]+)') {
        return $Matches[1].Trim().Trim('"')
    }
    return $null
}

function Get-SteamServiceExecutable {
    $commands = New-Object 'System.Collections.Generic.List[string]'
    $regPath = Get-RegistryValue -KeyPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Steam Client Service' -ValueName 'ImagePath'
    if ($regPath) {
        $regExe = Get-ExePathFromCommandLine -CommandLine $regPath
        if ($regExe) { return $regExe }
    }
    try {
        $wmi = Get-WmiObject -Class Win32_Service -Filter "Name='Steam Client Service'" -ErrorAction Stop
        if ($wmi -and $wmi.PathName) { [void]$commands.Add([string]$wmi.PathName) }
    } catch { }
    try {
        $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='Steam Client Service'" -ErrorAction Stop
        if ($cim -and $cim.PathName) { [void]$commands.Add([string]$cim.PathName) }
    } catch { }

    foreach ($cmd in $commands) {
        $exe = Get-ExePathFromCommandLine -CommandLine $cmd
        if ($exe) { return $exe }
    }
    return $null
}

function Get-GameMainExes {
    param(
        [string]$GameDir,
        [string]$InstallDirName
    )

    $gameDirNorm = $GameDir.TrimEnd('\')
    $files = @(Get-FilesLimited -Directory $gameDirNorm -Depth 0 -MaxDepth 4 -SkipDirRegex $script:SteamSkipSubDirRegex)
    $dirKey = ($InstallDirName -replace '[^0-9A-Za-z\u4e00-\u9fff]', '').ToLowerInvariant()

    $candidates = foreach ($f in $files) {
        if ($null -eq $f) { continue }
        $lowerName = $f.Name.ToLowerInvariant()
        if ($lowerName -match $script:JunkExeRegex) { continue }
        if ($lowerName -match 'mihomo') { continue }
        if ($f.FullName.Length -le $gameDirNorm.Length) { continue }
        $rel = $f.FullName.Substring($gameDirNorm.Length).TrimStart('\')
        $relDir = [IO.Path]::GetDirectoryName($rel)
        $isRoot = [string]::IsNullOrEmpty($relDir)
        $isBinariesWin64 = ($rel -match '(?i)(^|\\)Binaries\\Win64\\[^\\]+\.exe$')
        $isWin64Shipping = ($f.Name -match '(?i)-Win64-Shipping\.exe$')

        $baseKey = ([IO.Path]::GetFileNameWithoutExtension($f.Name) -replace '[^0-9A-Za-z\u4e00-\u9fff]', '').ToLowerInvariant()
        $similarToDir = $false
        if ($dirKey.Length -ge 2 -and $baseKey.Length -ge 2) {
            if ($baseKey -eq $dirKey -or $baseKey.Contains($dirKey) -or $dirKey.Contains($baseKey)) {
                $similarToDir = $true
            }
        }

        $priority = 0
        if ($isRoot) { $priority += 8 }
        if ($similarToDir) { $priority += 4 }
        if ($isBinariesWin64) { $priority += 4 }
        if ($isWin64Shipping) { $priority += 3 }

        [PSCustomObject]@{
            File     = $f
            Priority = $priority
            Size     = [int64]$f.Length
            Rel      = $rel
        }
    }

    $candidates |
        Sort-Object -Property @{ Expression = { $_.Priority }; Descending = $true },
                               @{ Expression = { $_.Size }; Descending = $true },
                               @{ Expression = { $_.Rel }; Descending = $false } |
        Select-Object -First 3
}

function Test-McLauncherName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($Name -like 'Plain Craft Launcher*.exe') { return $true }
    if ($Name -like 'HMCL*.exe') { return $true }
    if ($Name -like '*HMCL*.exe') { return $true }
    if ($Name -like 'WPFLauncher*.exe') { return $true }
    if ($Name -ieq 'Minecraft.Windows.exe') { return $true }
    if ($Name -ieq 'FeverGamesLauncher.exe') { return $true }
    if ($Name -ieq 'FeverGamesWeb.exe') { return $true }
    if ($Name -ieq 'CefSharp.BrowserSubprocess.exe') { return $true }
    return $false
}

function Add-McScanRoot {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $p = $Path.Trim().Trim('"') -replace '/', '\'
    try { $p = [IO.Path]::GetFullPath($p) } catch { return }
    if (Test-Path -LiteralPath $p -PathType Container) {
        if ($script:McRootsSeen.Add($p)) {
            [void]$script:McScanRoots.Add($p)
        }
    }
}

function Find-McLaunchersInDir {
    param(
        [string]$RootPath,
        [int]$MaxDepth = 3
    )
    if ([string]::IsNullOrWhiteSpace($RootPath)) { return }
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) { return }
    $files = @(Get-FilesLimited -Directory $RootPath -Depth 0 -MaxDepth $MaxDepth -SkipDirRegex '')
    foreach ($f in $files) {
        if ($null -eq $f) { continue }
        if (Test-McLauncherName -Name $f.Name) {
            [void](Add-GameCandidate -Path $f.FullName -Group 'Minecraft' -Label 'Minecraft Launcher')
        }
    }
}

# ============================================================
# 1. Steam 安装根目录（注册表 + 服务路径推导 + Program Files 兜底）
# ============================================================
$steamRegistrySpecs = @(
    @{ Key = 'HKCU:\Software\Valve\Steam'; Name = 'SteamPath' },
    @{ Key = 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam'; Name = 'InstallPath' },
    @{ Key = 'HKLM:\SOFTWARE\Valve\Steam'; Name = 'InstallPath' }
)
foreach ($spec in $steamRegistrySpecs) {
    $val = Get-RegistryValue -KeyPath $spec.Key -ValueName $spec.Name
    if ($val) { Add-SteamRoot -Path $val }
}

$programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
if ([string]::IsNullOrWhiteSpace($programFilesX86)) { $programFilesX86 = 'C:\Program Files (x86)' }
Add-SteamRoot -Path (Join-Path $programFilesX86 'Steam')

$steamServiceExe = Get-SteamServiceExecutable
if ($steamServiceExe) {
    try {
        $svcNorm = ($steamServiceExe.Trim().Trim('"')) -replace '/', '\'
        $svcNorm = [IO.Path]::GetFullPath($svcNorm)
        $svcBinDir = Split-Path -Parent $svcNorm
        if ((Split-Path -Leaf $svcBinDir) -ieq 'bin') {
            Add-SteamRoot -Path (Split-Path -Parent $svcBinDir)
        }
    } catch { }
}

# 解析所有已发现 Steam 根下的 libraryfolders.vdf，合并全部游戏库
$steamRootsSnapshot = @($script:SteamRoots)
foreach ($root in $steamRootsSnapshot) {
    $vdfPath = Join-Path (Join-Path $root 'steamapps') 'libraryfolders.vdf'
    foreach ($libPath in @(Get-SteamLibraryPathsFromVdf -VdfPath $vdfPath)) {
        Add-SteamRoot -Path $libPath
    }
}

# ============================================================
# 2. CS2（AppID 730）最高优先级
# ============================================================
$cs2ExeFound = $null
$cs2LegacyFound = $null
$cs2Dirs = New-Object 'System.Collections.Generic.List[string]'
$cs2DirSeen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)

foreach ($root in $script:SteamRoots) {
    $steamapps = Join-Path $root 'steamapps'
    $manifest730 = Join-Path $steamapps 'appmanifest_730.acf'
    $installDir = $null
    if (Test-Path -LiteralPath $manifest730 -PathType Leaf) {
        $rawAcf = Get-Content -LiteralPath $manifest730 -Raw -ErrorAction SilentlyContinue
        if ($rawAcf -and $rawAcf -match '(?im)^\s*"installdir"\s+"((?:[^"\\]|\\.)*)"') {
            $installDir = $Matches[1].Replace('\\', '\')
            if ([string]::IsNullOrWhiteSpace($installDir)) { $installDir = $null }
        }
    }
    if (-not $installDir) { $installDir = 'Counter-Strike Global Offensive' }
    $gameDir = Join-Path (Join-Path $steamapps 'common') $installDir
    if (Test-Path -LiteralPath $gameDir -PathType Container) {
        if ($cs2DirSeen.Add($gameDir)) { [void]$cs2Dirs.Add($gameDir) }
    }
}

# 先加入 cs2.exe，再加入 legacy 程序，确保 CS2 顺序优先
foreach ($dir in $cs2Dirs) {
    $candidate = Join-Path $dir 'game\bin\win64\cs2.exe'
    if (Add-GameCandidate -Path $candidate -Group 'CS2' -Label 'CS2') {
        $cs2ExeFound = $candidate
    }
}
foreach ($dir in $cs2Dirs) {
    $candidate = Join-Path $dir 'game\csgo\bin\legacy\csgo_legacy_app.exe'
    if (Add-GameCandidate -Path $candidate -Group 'CS2' -Label 'CS2 Legacy') {
        $cs2LegacyFound = $candidate
    }
}

# ============================================================
# 3. Steam 客户端白名单 + Steam Client Service 服务程序
# ============================================================
foreach ($root in $script:SteamRoots) {
    [void](Add-GameCandidate -Path (Join-Path $root 'steam.exe') -Group 'Steam' -Label 'Steam Client')

    # bin\cef\*\steamwebhelper.exe
    $cefRoot = Join-Path $root 'bin\cef'
    if (Test-Path -LiteralPath $cefRoot -PathType Container) {
        $cefSubDirs = @(Get-ChildItem -LiteralPath $cefRoot -Directory -Force -ErrorAction SilentlyContinue | Sort-Object Name)
        foreach ($cefDir in $cefSubDirs) {
            $helper = Join-Path $cefDir.FullName 'steamwebhelper.exe'
            [void](Add-GameCandidate -Path $helper -Group 'Steam' -Label 'Steam WebHelper')
        }
    }

    [void](Add-GameCandidate -Path (Join-Path $root 'bin\SteamService.exe') -Group 'Steam' -Label 'Steam Client Service')
    [void](Add-GameCandidate -Path (Join-Path $root 'gameoverlayui.exe') -Group 'Steam' -Label 'Steam Overlay')
    [void](Add-GameCandidate -Path (Join-Path $root 'gameoverlayui64.exe') -Group 'Steam' -Label 'Steam Overlay')
    [void](Add-GameCandidate -Path (Join-Path $root 'streaming_client.exe') -Group 'Steam' -Label 'Steam Streaming')
}
if ($steamServiceExe) {
    [void](Add-GameCandidate -Path $steamServiceExe -Group 'Steam' -Label 'Steam Client Service')
}

# ============================================================
# 4. 其他 Steam 游戏（每款最多 3 个主 exe）
# ============================================================
foreach ($root in $script:SteamRoots) {
    $steamapps = Join-Path $root 'steamapps'
    if (-not (Test-Path -LiteralPath $steamapps -PathType Container)) { continue }
    $manifests = @(Get-ChildItem -LiteralPath $steamapps -Filter 'appmanifest_*.acf' -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })
    foreach ($manifest in $manifests) {
        if ($manifest.Name -notmatch '^appmanifest_(\d+)\.acf$') { continue }
        $appId = $Matches[1]
        if ($appId -eq '730') { continue }
        if ($appId -eq '431960') { continue }

        $rawAcf = Get-Content -LiteralPath $manifest.FullName -Raw -ErrorAction SilentlyContinue
        if (-not $rawAcf) { continue }
        if ($rawAcf -notmatch '(?im)^\s*"installdir"\s+"((?:[^"\\]|\\.)*)"') { continue }
        $installDir = $Matches[1].Replace('\\', '\')
        if ([string]::IsNullOrWhiteSpace($installDir)) { continue }
        if ($installDir -match $script:SteamSkipInstallDirRegex) { continue }

        $gameDir = Join-Path (Join-Path $steamapps 'common') $installDir
        if (-not (Test-Path -LiteralPath $gameDir -PathType Container)) { continue }
        $gameDirKey = $gameDir.TrimEnd('\')
        if (-not $script:SteamGameDirsSeen.Add($gameDirKey)) { continue }

        $selected = @(Get-GameMainExes -GameDir $gameDirKey -InstallDirName $installDir)
        foreach ($item in $selected) {
            if ($null -eq $item) { continue }
            [void](Add-GameCandidate -Path $item.File.FullName -Group 'SteamGames' -Label $installDir)
        }
    }
}

# ============================================================
# 5. Minecraft Java 运行时（仅 %APPDATA%\.minecraft\runtime，不扫系统 JDK）
# ============================================================
if ($env:APPDATA) {
    $mcRuntimeRoot = Join-Path (Join-Path $env:APPDATA '.minecraft') 'runtime'
    if (Test-Path -LiteralPath $mcRuntimeRoot -PathType Container) {
        $runtimeDirs = @(Get-ChildItem -LiteralPath $mcRuntimeRoot -Directory -Force -ErrorAction SilentlyContinue | Sort-Object Name)
        foreach ($rtDir in $runtimeDirs) {
            $rtBin = Join-Path $rtDir.FullName 'bin'
            foreach ($exeName in @('java.exe', 'javaw.exe')) {
                [void](Add-GameCandidate -Path (Join-Path $rtBin $exeName) -Group 'MinecraftJava' -Label 'Minecraft Java Runtime')
            }
        }
    }
}

# ============================================================
# 6. Minecraft 已知启动器 / 网易我的世界自动探测
# ============================================================
$mcRegPattern = 'Minecraft|我的世界|FeverGames|网易我的世界|HMCL|Plain Craft'
$uninstallRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
foreach ($uRoot in $uninstallRoots) {
    if (-not (Test-Path -LiteralPath $uRoot)) { continue }
    $subKeys = @(Get-ChildItem -LiteralPath $uRoot -ErrorAction SilentlyContinue)
    foreach ($subKey in $subKeys) {
        $props = Get-ItemProperty -LiteralPath $subKey.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        $displayName = ''
        if ($null -ne $props.DisplayName) { $displayName = [string]$props.DisplayName }
        if (("$($subKey.PSChildName) $displayName") -notmatch $mcRegPattern) { continue }

        if ($null -ne $props.InstallLocation) {
            $loc = [string]$props.InstallLocation
            if (-not [string]::IsNullOrWhiteSpace($loc)) {
                Add-McScanRoot -Path $loc
                $locExe = Get-ExePathFromCommandLine -CommandLine $loc
                if ($locExe -and (Test-McLauncherName -Name ([IO.Path]::GetFileName($locExe)))) {
                    [void](Add-GameCandidate -Path $locExe -Group 'Minecraft' -Label 'Minecraft Launcher')
                }
            }
        }

        $rawCommands = @()
        if ($null -ne $props.UninstallString) { $rawCommands += [string]$props.UninstallString }
        if ($null -ne $props.DisplayIcon) { $rawCommands += [string]$props.DisplayIcon }
        foreach ($rawCommand in $rawCommands) {
            if ([string]::IsNullOrWhiteSpace($rawCommand)) { continue }
            $exePath = Get-ExePathFromCommandLine -CommandLine $rawCommand
            if (-not $exePath) { continue }
            if (Test-McLauncherName -Name ([IO.Path]::GetFileName($exePath))) {
                [void](Add-GameCandidate -Path $exePath -Group 'Minecraft' -Label 'Minecraft Launcher')
            }
            $exeDir = Split-Path -Parent $exePath
            if ($exeDir) { Add-McScanRoot -Path $exeDir }
        }
    }
}

# 固定盘顶层目录：仅匹配已知 Minecraft / 网易我的世界目录名
$fsDrives = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)
foreach ($drive in $fsDrives) {
    $driveRoot = $drive.Root
    if ([string]::IsNullOrWhiteSpace($driveRoot)) { continue }
    if (-not (Test-Path -LiteralPath $driveRoot -PathType Container)) { continue }
    $topDirs = @(Get-ChildItem -LiteralPath $driveRoot -Directory -Force -ErrorAction SilentlyContinue)
    foreach ($topDir in $topDirs) {
        if ($topDir.Name -match '^(我的世界|Minecraft|FeverApps|FeverGames|MCLDownload)$') {
            Add-McScanRoot -Path $topDir.FullName
        }
    }
}

foreach ($mcRoot in $script:McScanRoots) {
    Find-McLaunchersInDir -RootPath $mcRoot -MaxDepth 3
}

# ============================================================
# 输出 / 写文件
# ============================================================
$resultArray = @($script:Results | ForEach-Object { $_ })

if ($OutFile) {
    try {
        $fullOut = $OutFile
        try { $fullOut = [IO.Path]::GetFullPath($OutFile) } catch { }
        $parentDir = Split-Path -Parent $fullOut
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir -PathType Container)) {
            [void][IO.Directory]::CreateDirectory($parentDir)
        }
        [string[]]$outLines = @($resultArray | ForEach-Object { $_.Path })
        [IO.File]::WriteAllLines($fullOut, $outLines, (New-Object System.Text.UTF8Encoding($true)))
        if (-not $Quiet) { Write-Host "已写入 UTF-8 文件: $fullOut" }
    } catch {
        Write-Host "写入文件失败: $OutFile ($($_.Exception.Message))"
    }
}

if ($Quiet) {
    foreach ($entry in $resultArray) {
        $entry.Path
    }
    return
}

$groupTitles = [ordered]@{
    'CS2'           = 'CS2'
    'Steam'         = 'Steam 客户端'
    'SteamGames'    = 'Steam 其他游戏'
    'MinecraftJava' = 'Minecraft Java 运行时'
    'Minecraft'     = 'Minecraft 启动器'
}

Write-Host '=== 游戏 / 启动器主程序路径（Mullvad 按应用分流直连候选） ==='
Write-Host ("发现总数: {0}" -f $resultArray.Count)
if ($cs2ExeFound) {
    Write-Host ("CS2 命中: cs2.exe 已命中 -> {0}" -f $cs2ExeFound)
} else {
    Write-Host 'CS2 命中: cs2.exe 未命中'
}
if ($cs2LegacyFound) {
    Write-Host ("CS2 旧版入口: csgo_legacy_app.exe 已命中 -> {0}" -f $cs2LegacyFound)
} else {
    Write-Host 'CS2 旧版入口: csgo_legacy_app.exe 未命中'
}

foreach ($groupKey in $groupTitles.Keys) {
    $items = @($resultArray | Where-Object { $_.Group -eq $groupKey })
    Write-Host ("[{0}] {1} 个" -f $groupTitles[$groupKey], $items.Count)
    foreach ($item in $items) {
        Write-Host ("  {0}" -f $item.Path)
    }
}
