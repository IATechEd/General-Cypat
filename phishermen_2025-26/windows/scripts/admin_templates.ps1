Write-Host "=== Admin Templates Hardening (System + Windows Components) ===" -ForegroundColor Cyan

# Simple helper
function Set-RegistryValue {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [ValidateSet("DWord","String")][string]$Type = "DWord"
    )
    if ($Type -eq "DWord") {
        New-Item -Path $Path -Force -ErrorAction SilentlyContinue | Out-Null
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    } else {
        New-Item -Path $Path -Force -ErrorAction SilentlyContinue | Out-Null
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
    }
}

function Set-ServiceStartup {
    param(
        [string]$Name,
        [string]$StartupType
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        try {
            Write-Host "  [*] $Name -> $StartupType"
            Set-Service -Name $Name -StartupType $StartupType -ErrorAction SilentlyContinue
        } catch {}
    }
}

function Stop-And-DisableService {
    param([string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        try {
            if ($svc.Status -ne 'Stopped') {
                Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
            }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction SilentlyContinue
        } catch {}
    }
}

Write-Host "`n[21A] System policies..." -ForegroundColor Cyan

Write-Host "[21A.1] Logon settings..."

$sysPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

# Do not display last user name → Enabled
Set-RegistryValue -Path $sysPol -Name "DontDisplayLastUserName" -Value 1

# Always use classic logon: emulate via CTRL+ALT+DEL required & no picture/PIN
# (DisableCAD=0 means require Ctrl+Alt+Del)
Set-RegistryValue -Path $sysPol -Name "DisableCAD" -Value 0

# Turn off app notifications on lock screen
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "DisableLockScreenAppNotifications" -Value 1

# Block picture password / PIN sign-in
$sysLogonPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
Set-RegistryValue -Path $sysLogonPol -Name "BlockDomainPicturePassword" -Value 1
Set-RegistryValue -Path $sysLogonPol -Name "BlockDomainPINLogon" -Value 1

Write-Host "[21A.2] Power management..."

# Display & sleep after 1 minute (active scheme)
powercfg /X monitor-timeout-ac 1  | Out-Null
powercfg /X monitor-timeout-dc 1  | Out-Null
powercfg /X standby-timeout-ac 1  | Out-Null
powercfg /X standby-timeout-dc 1  | Out-Null

# Require password on wakeup
# AC
powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1 | Out-Null
# DC
powercfg /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1 | Out-Null
powercfg /SETACTIVE SCHEME_CURRENT | Out-Null

Write-Host "[21A.3] Removable storage restrictions..."

$remRoot = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"

# All removable classes: deny write + execute
Set-RegistryValue -Path $remRoot -Name "Deny_Write"    -Value 1
Set-RegistryValue -Path $remRoot -Name "Deny_Execute"  -Value 1

# Additional conservative subkeys for common storage types
foreach ($sub in @("CDROM","Floppy","Tape","WPD")) {
    $path = Join-Path $remRoot $sub
    Set-RegistryValue -Path $path -Name "Deny_Write"   -Value 1
    Set-RegistryValue -Path $path -Name "Deny_Execute" -Value 1
}

Write-Host "[21A.4] Script processing (startup/shutdown async)..."

# Enabled "Run startup scripts asynchronously" → RunStartupScriptSync = 0
Set-RegistryValue -Path $sysLogonPol -Name "RunStartupScriptSync"  -Value 0
# Enabled "Run shutdown scripts asynchronously" → RunShutdownScriptSync = 0
Set-RegistryValue -Path $sysLogonPol -Name "RunShutdownScriptSync" -Value 0

Write-Host "[21A.5] Windows Time service configuration..."

$w32Config = "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config"
$w32Params = "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters"
$w32Ntp    = "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient"

Set-RegistryValue -Path $w32Config -Name "AnnounceFlags"              -Value 5
Set-RegistryValue -Path $w32Params -Name "Type"                        -Value "NTP" -Type String
Set-RegistryValue -Path $w32Config -Name "CrossSiteSyncFlags"         -Value 2
Set-RegistryValue -Path $w32Config -Name "ResolvePeerBackoffMinutes"  -Value 15
Set-RegistryValue -Path $w32Config -Name "ResolvePeerBackoffMaxTimes" -Value 7
Set-RegistryValue -Path $w32Ntp    -Name "SpecialPollInterval"        -Value 3600
Set-RegistryValue -Path $w32Config -Name "MaxPosPhaseCorrection"      -Value 172800
Set-RegistryValue -Path $w32Config -Name "MaxNegPhaseCorrection"      -Value 172800

Write-Host "[21A.6] Audit process creation command line..."

$auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
Set-RegistryValue -Path $auditKey -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1

Write-Host "[21A.7] Device installation restrictions..."

$devRestr = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
Set-RegistryValue -Path $devRestr -Name "DenyUnspecified"      -Value 1   # Prevent devices not covered by other policies
Set-RegistryValue -Path $devRestr -Name "DenyRemovableDevices" -Value 1   # Prevent removable devices
Set-RegistryValue -Path $devRestr -Name "AllowRemoteRPC"       -Value 0

Write-Host "[21A.8] Group Policy behavior..."

# Turn off background refresh of GP → Disabled → DisableBkGndGroupPolicy = 0
Set-RegistryValue -Path $sysLogonPol -Name "DisableBkGndGroupPolicy" -Value 0

# Configure registry policy processing, scheduled update → conservative enable
$gpPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy"
Set-RegistryValue -Path $gpPol -Name "DisableUserPolicy"      -Value 0
Set-RegistryValue -Path $gpPol -Name "DisableComputerPolicy"  -Value 0

Write-Host "`n[21B] Windows Components policies..." -ForegroundColor Cyan

Write-Host "[21B.1] SmartScreen..."

# For Explorer / Shell
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" -Name "SmartScreenEnabled" -Value "RequireAdmin" -Type String
# For system-wide SmartScreen
$sysSmart = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
Set-RegistryValue -Path $sysSmart -Name "EnableSmartScreen"    -Value 1
Set-RegistryValue -Path $sysSmart -Name "ShellSmartScreenLevel" -Value "Block" -Type String

Write-Host "[21B.2] Explorer / File Explorer..."

$explPolHKLM = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer"
$explPolHKCU = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Explorer"

# Turn off display of recent files / frequent places / Quick Access recents
Set-RegistryValue -Path $explPolHKLM -Name "ShowRecent"   -Value 0
Set-RegistryValue -Path $explPolHKLM -Name "ShowFrequent" -Value 0
Set-RegistryValue -Path $explPolHKCU -Name "NoRecentDocsHistory" -Value 1

# Turn off Windows+X hotkeys
Set-RegistryValue -Path $explPolHKCU -Name "NoWinKeys" -Value 1

# Turn off indexing encrypted files
$searchPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
Set-RegistryValue -Path $searchPol -Name "AllowIndexingEncryptedStoresOrItems" -Value 0

Write-Host "[21B.4] Remote Desktop Services GP..."

$tsPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"

# Allow remote connections → Disabled
Set-RegistryValue -Path $tsPol -Name "fDenyTSConnections" -Value 1

# Require NLA → Enabled
Set-RegistryValue -Path $tsPol -Name "UserAuthentication" -Value 1

# Restrict delegation → disable credential delegation (done in earlier RDP script as well)
$credDelBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation"
Set-RegistryValue -Path $credDelBase -Name "Enabled" -Value 0

# Restrict RDP redirection → Enabled
Set-RegistryValue -Path $tsPol -Name "fDisableCdm" -Value 1   # disable drive redirection
Set-RegistryValue -Path $tsPol -Name "fDisableLPT" -Value 1
Set-RegistryValue -Path $tsPol -Name "fDisableClip" -Value 1

Write-Host "[21B.5] Windows Installer policies..."

$msiPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"

# Always install with elevated privileges → Disabled
Set-RegistryValue -Path $msiPol -Name "AlwaysInstallElevated" -Value 0

# Turn off Windows Installer → Enabled → DisableMSI=2
Set-RegistryValue -Path $msiPol -Name "DisableMSI" -Value 2

# Prohibit removable media installations → Enabled
Set-RegistryValue -Path $msiPol -Name "DisableMedia" -Value 1

Write-Host "[21B.6] Edge / browser settings..."

$edgePol = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"

# Dangerous site protection → SmartScreen on (block dangerous)
Set-RegistryValue -Path $edgePol -Name "SmartScreenEnabled" -Value 1

# Disable extensions except approved
Set-RegistryValue -Path $edgePol -Name "ExtensionsEnabled" -Value 0

# Disable password manager
Set-RegistryValue -Path $edgePol -Name "PasswordManagerEnabled" -Value 0

Write-Host "[21B.7] Windows Store..."

$storePol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Store"
Set-RegistryValue -Path $storePol -Name "RemoveWindowsStore"     -Value 1   # Turn off Store
Set-RegistryValue -Path $storePol -Name "DisableStoreApps"       -Value 1
Set-RegistryValue -Path $storePol -Name "DisableConsumerFeatures" -Value 1

Write-Host "[21B.8] Windows Hello / biometrics / PIN..."

# Turn off Windows Hello for Business
$helloPol = "HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork"
Set-RegistryValue -Path $helloPol -Name "Enabled" -Value 0

# Turn off biometrics + facial recognition
$bioPol = "HKLM:\SOFTWARE\Policies\Microsoft\Biometrics"
Set-RegistryValue -Path $bioPol -Name "Enabled" -Value 0
Set-RegistryValue -Path "$bioPol\FacialFeatures" -Name "Enabled" -Value 0

# Turn off PIN sign-in (additional belt-and-suspenders with 21A.1)
Set-RegistryValue -Path "$helloPol\PINComplexity" -Name "Enabled" -Value 0

Write-Host "[21B.9] OneDrive..."

$odPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive"
Set-RegistryValue -Path $odPol -Name "DisableFileSyncNGSC" -Value 1

Write-Host "[21B.10] Work Folders..."

$wfPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkFolders"
Set-RegistryValue -Path $wfPol -Name "AllowWorkFolders" -Value 0

Write-Host "[21B.11] App Privacy..."

$appPriv = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy"
# 2 = Force deny
Set-RegistryValue -Path $appPriv -Name "LetAppsAccessCamera"        -Value 2
Set-RegistryValue -Path $appPriv -Name "LetAppsAccessMicrophone"    -Value 2
Set-RegistryValue -Path $appPriv -Name "LetAppsAccessLocation"      -Value 2
Set-RegistryValue -Path $appPriv -Name "LetAppsAccessContacts"      -Value 2
Set-RegistryValue -Path $appPriv -Name "LetAppsAccessCalendar"      -Value 2
Set-RegistryValue -Path $appPriv -Name "LetAppsAccessMessaging"     -Value 2

Write-Host "[21B.12] Delivery Optimization..."

$doPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
# Download mode Disabled
Set-RegistryValue -Path $doPol -Name "DODownloadMode" -Value 0
# Disable peer-to-peer
Set-RegistryValue -Path $doPol -Name "DOAllowPeerCaching" -Value 0

Write-Host "[21B.13] Windows Error Reporting..."

$werPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting"
Set-RegistryValue -Path $werPol -Name "Disabled" -Value 1

Write-Host "[21B.14] Search / Cortana..."

$searchPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
Set-RegistryValue -Path $searchPol -Name "AllowCortana"         -Value 0
Set-RegistryValue -Path $searchPol -Name "AllowCortanaAboveLock" -Value 0
Set-RegistryValue -Path $searchPol -Name "AllowCloudSearch"     -Value 0
Set-RegistryValue -Path $searchPol -Name "DisableWebSearch"     -Value 1

Write-Host "`n=== Admin Templates Hardening Complete (21A + 21B) ===" -ForegroundColor Green
Write-Host "A reboot and gpupdate /force are recommended to fully apply these policies."
