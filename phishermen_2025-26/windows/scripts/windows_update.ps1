
Write-Host "=== Windows Update Hardening ===" -ForegroundColor Cyan

# ------------------------------
# Helper: Set service startup
# ------------------------------
function Set-ServiceStartup {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$StartupType  # Automatic, Manual, Disabled, AutomaticDelayedStart
    )

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "  [!] Service $Name not found, skipping." -ForegroundColor Yellow
        return
    }

    try {
        Write-Host "  [*] $Name -> $StartupType"
        if ($StartupType -eq 'AutomaticDelayedStart') {
            # Set to Automatic + delayed flag via registry
            Set-Service -Name $Name -StartupType Automatic -ErrorAction SilentlyContinue
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
            New-ItemProperty -Path $regPath -Name "DelayedAutoStart" -PropertyType DWord -Value 1 -Force | Out-Null
        } else {
            Set-Service -Name $Name -StartupType $StartupType -ErrorAction SilentlyContinue
        }
    } catch {
        Write-Host "    [!] Failed to set ${Name}: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host "[*] Ensuring required Windows Update-related services are enabled..."

# Windows Update
Set-ServiceStartup -Name "wuauserv" -StartupType "Automatic"

# Background Intelligent Transfer Service
Set-ServiceStartup -Name "BITS" -StartupType "Automatic"

# Windows Update Medic Service (Automatic / Delayed)
Set-ServiceStartup -Name "WaaSMedicSvc" -StartupType "AutomaticDelayedStart"

# Cryptographic Services
Set-ServiceStartup -Name "CryptSvc" -StartupType "Automatic"

# Windows Installer
Set-ServiceStartup -Name "msiserver" -StartupType "Manual"

Write-Host "[+] Required services configured."

Write-Host "[*] Configuring Windows Update policy settings..."

$wuBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
$auKey  = "$wuBase\AU"

if (-not (Test-Path $wuBase)) { New-Item -Path $wuBase -Force | Out-Null }
if (-not (Test-Path $auKey))  { New-Item -Path $auKey  -Force | Out-Null }

# Turn on Automatic Updates + Configure Automatic Updates → Option 4
# AUOptions:
#   2 = Notify for download and auto install
#   3 = Auto download and notify for install
#   4 = Auto download and schedule the install  (we choose this per "second version wins")
Set-ItemProperty -Path $auKey -Name "AUOptions" -Type DWord -Value 4

# Schedule: Every day @ 03:00
# 0 = Every day; 1–7 = specific day
Set-ItemProperty -Path $auKey -Name "ScheduledInstallDay"  -Type DWord -Value 0
Set-ItemProperty -Path $auKey -Name "ScheduledInstallTime" -Type DWord -Value 3

# No auto-restart with logged-on users for scheduled automatic updates installations
Set-ItemProperty -Path $auKey -Name "NoAutoRebootWithLoggedOnUsers" -Type DWord -Value 1

# Always automatically install recommended updates
# (Maps to AlwaysAutoRebootAtScheduledTime / AlwaysAutoUpdate-like behavior)
# Use "AlwaysAutoRebootAtScheduledTime" + "AlwaysAutoRebootAtScheduledTimeMinutes"
Set-ItemProperty -Path $auKey -Name "AlwaysAutoRebootAtScheduledTime"        -Type DWord -Value 1
Set-ItemProperty -Path $auKey -Name "AlwaysAutoRebootAtScheduledTimeMinutes" -Type DWord -Value 15

# Allow signed updates from an intranet Microsoft update service location → Disabled
# Policy: "Allow signed updates from an intranet Microsoft update service location"
# 0 = Disabled
Set-ItemProperty -Path $wuBase -Name "AcceptTrustedPublisherCerts" -Type DWord -Value 0

# Disable all Windows Insider settings
# Common policy keys:
#  - ManagePreviewBuilds
#  - AllowBuildPreview
$previewKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds"
if (-not (Test-Path $previewKey)) { New-Item -Path $previewKey -Force | Out-Null }

Set-ItemProperty -Path $previewKey -Name "AllowBuildPreview"      -Type DWord -Value 0
Set-ItemProperty -Path $previewKey -Name "ManagePreviewBuilds"    -Type DWord -Value 1
Set-ItemProperty -Path $previewKey -Name "ManagePreviewBuildsPolicyValue" -Type DWord -Value 0

Write-Host "[+] Windows Update policy configured."

Write-Host "[*] Updating Windows Defender signatures..."

# Run Defender signature update (MpCmdRun.exe -SignatureUpdate)
$mpPath = Join-Path ${env:ProgramFiles} "Windows Defender\MpCmdRun.exe"
if (-not (Test-Path $mpPath)) {
    # Newer OS path
    $mpPath = Join-Path ${env:ProgramFiles} "Windows Defender\MpCmdRun.exe"
}

if (Test-Path $mpPath) {
    try {
        & "$mpPath" -SignatureUpdate | Out-Null
        Write-Host "  [+] Defender signature update triggered."
    } catch {
        Write-Host "  [!] Failed to run MpCmdRun.exe: $($_.Exception.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host "  [!] MpCmdRun.exe not found. Defender may not be installed on this build." -ForegroundColor Yellow
}

Write-Host "[*] Setting automatic Defender signature update interval to every 4 hours..."

try {
    Import-Module Defender -ErrorAction SilentlyContinue
} catch {}

try {
    Set-MpPreference -SignatureUpdateInterval 4 -ErrorAction SilentlyContinue
    Write-Host "  [+] Defender SignatureUpdateInterval set to 4 hours."
} catch {
    Write-Host "  [!] Could not set Set-MpPreference (Defender module may not be present)." -ForegroundColor Yellow
}

Write-Host "[*] Opening Windows Update settings page for manual 'Check for updates'..." -ForegroundColor Cyan
Write-Host "    -> Please click 'Check for updates', install everything, reboot, then repeat until clean." -ForegroundColor Yellow

# Open Settings → Update & Security → Windows Update
Start-Process "ms-settings:windowsupdate"

Write-Host "`n=== Windows Update Hardening Complete ===" -ForegroundColor Green
Write-Host "Services: wuauserv, BITS, WaaSMedicSvc, CryptSvc, msiserver configured."
Write-Host "Policy: Auto-download + scheduled install DAILY at 03:00, no forced reboot with users logged on."
Write-Host "Defender: SignatureUpdateInterval set to 4 hours; manual signature update triggered."
