Write-Host "=== Disk & Temp Cleanup (CDC/CP Safe) ===" -ForegroundColor Cyan

Write-Host "`n[*] Triggering Deep Disk Cleanup..."

# Smart way to silently queue Disk Cleanup tasks:
# StateFlags0001 = 2 => mark for cleanup, then cleanmgr.exe /sagerun:1 executes them
$cleanKeys = @(
    "ActiveSetupTempFiles",
    "BranchCache",
    "DownloadedProgramFiles",
    "InternetCacheFiles",
    "MemoryDumpFiles",
    "OfflinePagesFiles",
    "PreviousInstallations",
    "RecycleBin",
    "ServicePackCleanup",
    "SetupLogFiles",
    "SystemErrorMemoryDumpFiles",
    "SystemErrorMinidumpFiles",
    "TemporaryFiles",
    "TemporarySetupFiles",
    "ThumbnailCache",
    "UpdateCleanup",
    "UpgradeDiscardedFiles",
    "WindowsErrorReportingFiles"
)

$regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"

foreach ($key in $cleanKeys) {
    $path = Join-Path $regPath $key
    if (Test-Path $path) {
        Write-Host "  [-] Enabling cleanup for: $key"
        New-ItemProperty -Path $path -Name "StateFlags0001" -Value 2 -PropertyType DWord -Force | Out-Null
    }
}

Write-Host "  [+] Running automated Disk Cleanup..."
cleanmgr.exe /sagerun:1

Write-Host "`n[*] Deleting ALL Temp files (users + Windows\Temp)..."

# Delete user temp directories
Get-ChildItem -Path "C:\Users\*\AppData\Local\Temp" -Recurse -Force -ErrorAction SilentlyContinue |
    Remove-Item -Force -Recurse -ErrorAction SilentlyContinue

# Delete system temp
Get-ChildItem -Path "C:\Windows\Temp" -Recurse -Force -ErrorAction SilentlyContinue |
    Remove-Item -Force -Recurse -ErrorAction SilentlyContinue

Write-Host "  [+] Temp cleanup complete."

Write-Host "`n[*] Cleaning browser caches..."

# Chrome
Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Cache" -Recurse -Force -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# Edge
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Edge\User Data\*\Cache" -Recurse -Force -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# Firefox
Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles\*\cache2" -Recurse -Force -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "  [+] Browser cache cleaned."

Write-Host "`n[*] Skipping event log cleanup (per policy: DO NOT clear logs unless scenario requires)." -ForegroundColor Yellow

Write-Host "`n[*] Running DISM Windows Update Cleanup (StartComponentCleanup + ResetBase)..."
Dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase | Out-Null

Write-Host "`n=== Disk / Temp / Browser Cleanup Complete ===" -ForegroundColor Green
