param(
    [switch]$LocalOnly,
    [switch]$SkipPath
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ReleaseDir = Join-Path $RepoRoot "target\release"
$GuiExe = Join-Path $ReleaseDir "claude-preflight.exe"
$CliExe = Join-Path $ReleaseDir "claude-preflight-cli.exe"
$IconPath = Join-Path $RepoRoot "crates\preflight-gui\icons\icon.ico"
$BinDir = Join-Path $RepoRoot "bin"

if (-not (Test-Path $GuiExe) -or -not (Test-Path $CliExe)) {
    throw "未在 $ReleaseDir 找到发布版可执行文件，请先在 $RepoRoot 目录执行 'cargo build --release'。"
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

# CLI & GUI wrapper shims (safe UTF-8 console mode for CJK + emoji node names)
$cliShim = @"
@echo off
chcp 65001 >nul 2>&1
"$CliExe" %*
"@
Set-Content -Path (Join-Path $BinDir "claude-preflight.cmd") -Value $cliShim -Encoding ASCII
Set-Content -Path (Join-Path $BinDir "cpf.cmd") -Value $cliShim -Encoding ASCII

$guiShim = @"
@echo off
start "" "$GuiExe" %*
"@
Set-Content -Path (Join-Path $BinDir "claude-preflight-gui.cmd") -Value $guiShim -Encoding ASCII

function New-ShortcutFile {
    param(
        [string]$ShortcutPath,
        [string]$TargetPath,
        [string]$WorkingDir,
        [string]$Description,
        [string]$IconLocation
    )
    $parent = Split-Path -Parent $ShortcutPath
    if (-not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $TargetPath
    $sc.WorkingDirectory = $WorkingDir
    $sc.Description = $Description
    if (Test-Path $IconLocation) {
        $sc.IconLocation = $IconLocation
    }
    $sc.Save()
}

# 始终在 bin\ 目录生成本地快捷方式并清理旧英文快捷方式
$shortcutName = "Claude 启动前安全卫士.lnk"
$legacyShortcutName = "Claude Preflight Guard.lnk"
$shortcutDesc = "Claude Desktop 与 Claude Code 启动前合规、路由分流与网络卫生安全自检工具"

$legacyLocalLnk = Join-Path $BinDir $legacyShortcutName
if (Test-Path $legacyLocalLnk) { Remove-Item -Force $legacyLocalLnk }

$localLnk = Join-Path $BinDir $shortcutName
New-ShortcutFile -ShortcutPath $localLnk -TargetPath $GuiExe -WorkingDir $RepoRoot `
    -Description $shortcutDesc `
    -IconLocation $IconPath

Write-Host "[成功] 已在 $BinDir 创建命令行脚本与本地快捷方式"

if ($LocalOnly) {
    Write-Host "[提示] 已指定 -LocalOnly：跳过桌面、开始菜单与用户 PATH 修改。"
    exit 0
}

$desktopDir = [Environment]::GetFolderPath("Desktop")
$legacyDesktopLnk = Join-Path $desktopDir $legacyShortcutName
if (Test-Path $legacyDesktopLnk) { Remove-Item -Force $legacyDesktopLnk }
$desktopLnk = Join-Path $desktopDir $shortcutName
New-ShortcutFile -ShortcutPath $desktopLnk -TargetPath $GuiExe -WorkingDir $RepoRoot `
    -Description $shortcutDesc `
    -IconLocation $IconPath
Write-Host "[成功] 已创建桌面快捷方式：$desktopLnk"

$startMenuDir = [Environment]::GetFolderPath("Programs")
$legacyStartMenuLnk = Join-Path $startMenuDir $legacyShortcutName
if (Test-Path $legacyStartMenuLnk) { Remove-Item -Force $legacyStartMenuLnk }
$startMenuLnk = Join-Path $startMenuDir $shortcutName
New-ShortcutFile -ShortcutPath $startMenuLnk -TargetPath $GuiExe -WorkingDir $RepoRoot `
    -Description $shortcutDesc `
    -IconLocation $IconPath
Write-Host "[成功] 已创建开始菜单快捷方式：$startMenuLnk"

if (-not $SkipPath) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if ($userPath) {
        $entries = $userPath.Split(";") | Where-Object { $_ -and $_.Trim() -ne "" }
    }
    $already = $entries | Where-Object { $_.TrimEnd("\") -ieq $BinDir.TrimEnd("\") }
    if (-not $already) {
        $newPath = ($entries + $BinDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "[成功] 已将 $BinDir 添加到用户 PATH（重开终端后即可使用 'cpf' 或 'claude-preflight'）。"
    } else {
        Write-Host "[提示] $BinDir 已存在于用户 PATH 中。"
    }
}
