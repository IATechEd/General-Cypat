Write-Host "`n[*] Disabling System Protection on all drives..." -ForegroundColor Cyan

# Disable via WMI for every drive that supports restore points
try {
    $vols = Get-CimInstance -ClassName Win32_ShadowCopyStorage -ErrorAction SilentlyContinue
} catch {
    $vols = $null
}

# Use built-in DISABLER through wmic
$drives = Get-WmiObject Win32_LogicalDisk | Where-Object { $_.DriveType -eq 3 }

foreach ($d in $drives) {
    $letter = $d.DeviceID
    Write-Host "  [-] Disabling System Restore on $letter" -ForegroundColor Yellow
    try {
        vssadmin delete shadows /for=$letter /all /quiet | Out-Null
    } catch {}
}

# Disable System Restore globally
try {
    Disable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
    foreach ($d in $drives) {
        Disable-ComputerRestore -Drive $d.DeviceID -ErrorAction SilentlyContinue
    }
} catch {}

Write-Host "  [+] System Protection disabled on all drives."

Write-Host "`n[*] Disabling recovery options + startup repair..." -ForegroundColor Cyan

# Disable automatic restart on system failure
try {
    wmic RecoverOS set AutoReboot = False | Out-Null
    Write-Host "  [+] Automatic restart on system failure disabled."
} catch {}

# Disable Startup Repair + recovery environment
try {
    bcdedit /set {default} bootstatuspolicy IgnoreAllFailures | Out-Null
    bcdedit /set {default} recoveryenabled No | Out-Null
    Write-Host "  [+] Startup Repair disabled (IgnoreAllFailures + recoveryenabled No)."
} catch {
    Write-Host "  [!] Could not modify BCDEdit boot entries (likely not EFI or no permission)." -ForegroundColor Red
}

Write-Host "`n[*] Disabling File History and Windows Backup..." -ForegroundColor Cyan

# Stop File History service
try {
    Stop-Service -Name fhsvc -Force -ErrorAction SilentlyContinue
    Set-Service -Name fhsvc -StartupType Disabled -ErrorAction SilentlyContinue
    Write-Host "  [+] File History service disabled."
} catch {}

# Disable Backup & Restore (Windows 7) scheduled jobs
$win7Tasks = @(
    "\Microsoft\Windows\WindowsBackup\AutomaticBackup",
    "\Microsoft\Windows\WindowsBackup\Windows Backup Monitor"
)

foreach ($t in $win7Tasks) {
    try {
        schtasks.exe /Change /TN $t /DISABLE | Out-Null
        Write-Host "  [-] Disabled backup task: $t"
    } catch {}
}

Write-Host "  [+] Windows Backup & File History disabled."

Write-Host "`n[*] Disabling legacy shadow copy services (Previous Versions)..." -ForegroundColor Cyan

# Shadow Copy services
$shadowServices = @(
    "VSS",                  # Volume Shadow Copy
    "swprv",                # Microsoft Software Shadow Copy Provider
    "wbengine"              # Windows Backup Engine
)

foreach ($svc in $shadowServices) {
    try {
        Stop-Service $svc -Force -ErrorAction SilentlyContinue
        Set-Service $svc -StartupType Disabled -ErrorAction SilentlyContinue
        Write-Host "  [-] Disabled: $svc"
    } catch {}
}

Write-Host "  [+] Legacy backup / Shadow Copy features disabled."

Write-Host "`n[*] Running DISM component cleanup..." -ForegroundColor Cyan

try {
    Dism.exe /online /Cleanup-Image /StartComponentCleanup /ResetBase | Out-Null
    Write-Host "  [+] DISM cleanup completed."
} catch {
    Write-Host "  [!] DISM cleanup failed: $($_.Exception.Message)" -ForegroundColor Red
}

# ------------------------------------------------------------

Write-Host "`n=== Hardening Complete ===" -ForegroundColor Green
Write-Host "System Protection OFF, recovery disabled, backups removed, VSS disabled, DISM reset-base done."
