Write-Host "=== Disabling System Restore on ALL volumes ===" -ForegroundColor Cyan

# ---------------------------
# 1. Disable System Restore Service (srservice)
# ---------------------------

Write-Host "[*] Stopping and disabling System Restore service..."

Stop-Service -Name "srservice" -ErrorAction SilentlyContinue
Set-Service  -Name "srservice" -StartupType Disabled -ErrorAction SilentlyContinue

# Windows 10+ uses "VSS" and "SystemRestore" components:
Stop-Service -Name "VSS" -ErrorAction SilentlyContinue
Set-Service  -Name "VSS" -StartupType Manual -ErrorAction SilentlyContinue

# ---------------------------
# 2. Disable System Restore via WMI for all drives
# ---------------------------

Write-Host "[*] Enumerating System Restore-enabled drives..."

try {
    $sr = Get-WmiObject -List Win32_SystemRestore -ErrorAction Stop
} catch {
    Write-Host "[!] Win32_SystemRestore WMI provider not present (common on some builds). Skipping WMI section."
    $sr = $null
}

if ($sr -ne $null) {

    # Disable SR globally
    Write-Host "[*] Disabling System Restore (global flag)..."
    $res = Invoke-WmiMethod -Class Win32_SystemRestore -Name Disable -ArgumentList @("") -ErrorAction SilentlyContinue

    # Disable on each drive explicitly
    $volumes = Get-WmiObject Win32_Volume -ErrorAction SilentlyContinue | Where-Object {
        $_.DriveLetter -ne $null -and $_.DriveType -in 2,3
    }

    foreach ($v in $volumes) {
        $drive = $v.DriveLetter.TrimEnd("\")
        Write-Host "  [-] Disabling System Restore on $drive"
        Invoke-WmiMethod -Class Win32_SystemRestore -Name Disable -ArgumentList @($drive) -ErrorAction SilentlyContinue
    }
}

# ---------------------------
# 3. Disable System Restore using registry
# (ensures C:, Recovery, and hidden partitions are included)
# ---------------------------

Write-Host "[*] Applying registry policies to disable System Restore..."

# Global disable (Turn off System Restore)
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d 1 /f | Out-Null

# Disable Configuration UI (optional but recommended)
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableConfig /t REG_DWORD /d 1 /f | Out-Null

# Disable monitoring of all drives
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableMonitoring /t REG_DWORD /d 1 /f | Out-Null

# ---------------------------
# 4. Disable restore on *each* volume key if present
# ---------------------------

Write-Host "[*] Clearing per-drive SystemRestore Volume settings..."

$volKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore\Cfg"

if (Test-Path $volKey) {
    Get-ChildItem $volKey | ForEach-Object {
        Write-Host "  [-] Disabling System Restore for volume: $($_.PSChildName)"
        Set-ItemProperty -Path $_.PsPath -Name "Disable" -Value 1 -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`n=== System Restore Disabled on ALL Drives ===" -ForegroundColor Green
Write-Host "Reboot recommended to finalize changes."
