Write-Host "=== CyberPatriot Admin Templates Hardening (Targeted) ===" -ForegroundColor Cyan

function Set-RegDword {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][int]$Value
    )
    New-Item -Path $Path -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

function Set-RegString {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Value
    )
    New-Item -Path $Path -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

# ---------------------------------------------------------
# 1. Prevent privilege escalation via MSI
# ---------------------------------------------------------
$msiPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"

# AlwaysInstallElevated must be disabled
Set-RegDword $msiPol "AlwaysInstallElevated" 0

# Prevent MSI installs from removable media
Set-RegDword $msiPol "DisableMedia" 1

# ---------------------------------------------------------
# 2. SmartScreen enforcement (Explorer + system)
# ---------------------------------------------------------
Set-RegString "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" `
    "SmartScreenEnabled" "RequireAdmin"

$sysSmart = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
Set-RegDword  $sysSmart "EnableSmartScreen" 1
Set-RegString $sysSmart "ShellSmartScreenLevel" "Block"

# ---------------------------------------------------------
# 3. Block credential harvesting via browser features
# ---------------------------------------------------------
$edgePol = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"

Set-RegDword $edgePol "PasswordManagerEnabled" 0
Set-RegDword $edgePol "AutofillAddressEnabled" 0
Set-RegDword $edgePol "AutofillCreditCardEnabled" 0

# ---------------------------------------------------------
# 4. Block removable storage execution (not full disable)
# ---------------------------------------------------------
$remRoot = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
Set-RegDword $remRoot "Deny_Execute" 1

# ---------------------------------------------------------
# 5. Process creation logging (pairs with auditpol)
# ---------------------------------------------------------
$auditProc = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
Set-RegDword $auditProc "ProcessCreationIncludeCmdLine_Enabled" 1

# ---------------------------------------------------------
# 6. Disable Windows Store (common unwanted software vector)
# ---------------------------------------------------------
$storePol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Store"
Set-RegDword $storePol "RemoveWindowsStore" 1
Set-RegDword $storePol "DisableConsumerFeatures" 1

# ---------------------------------------------------------
# 7. Disable OneDrive (data exfiltration + persistence vector)
# ---------------------------------------------------------
$odPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive"
Set-RegDword $odPol "DisableFileSyncNGSC" 1

Write-Host "=== Targeted Admin Templates Hardening Complete ===" -ForegroundColor Green
Write-Host "Reboot or gpupdate /force recommended."
