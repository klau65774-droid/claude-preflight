$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $RepoRoot "bin"

foreach ($name in @("Claude 启动前安全卫士.lnk", "Claude Preflight Guard.lnk")) {
    $desktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) $name
    if (Test-Path $desktopLnk) {
        Remove-Item -Force $desktopLnk
        Write-Host "[成功] 已移除桌面快捷方式：$desktopLnk"
    }

    $startMenuLnk = Join-Path ([Environment]::GetFolderPath("Programs")) $name
    if (Test-Path $startMenuLnk) {
        Remove-Item -Force $startMenuLnk
        Write-Host "[成功] 已移除开始菜单快捷方式：$startMenuLnk"
    }
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath) {
    $filtered = $userPath.Split(";") | Where-Object { $_ -and ($_.TrimEnd("\") -ine $BinDir.TrimEnd("\")) }
    [Environment]::SetEnvironmentVariable("Path", ($filtered -join ";"), "User")
    Write-Host "[成功] 已从用户 PATH 中移除 $BinDir（如存在）。"
}
