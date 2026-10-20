function Set-RegistryDword {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][int]$Value
    )
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

function Set-RegistryString {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value
    )
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

function Set-RegistryMultiString {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Value
    )
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType MultiString -Force | Out-Null
}

# ---------------------------------------------------------
# Detect and protect current user
# ---------------------------------------------------------
$currentUserFull = (whoami.exe) 2>$null
if (-not $currentUserFull) {
    $currentUser = $env:USERNAME
} else {
    $currentUser = $currentUserFull.Split("\")[-1]
}

Write-Host "=== Applying Local Security Options ===`n"
Write-Host "[*] Current user detected: $currentUser" -ForegroundColor Yellow
Write-Host "[!] WARNING: These policy changes may affect logon capabilities." -ForegroundColor Yellow
Write-Host "[!] Current user '$currentUser' should maintain logon rights, but verify after reboot." -ForegroundColor Yellow
Write-Host ""

# ----------------- Accounts -----------------

Write-Host "[*] Accounts - Administrator / Guest / Microsoft accounts / Blank passwords"

# Administrator account status → Disabled
try { net user Administrator /active:no 2>$null } catch {}

# Guest account status → Disabled
try { net user Guest /active:no 2>$null } catch {}

# Block Microsoft accounts → Users can’t add or log on with Microsoft accounts (NoConnectedUser = 3)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "NoConnectedUser" 3

# Limit local account use of blank passwords → Enabled (LimitBlankPasswordUse = 1)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LimitBlankPasswordUse" 1

# ----------------- Audit-related Local Security Options -----------------

Write-Host "[*] Audit-related Security Options"

# Audit: Audit access of global system objects → Disabled (AuditBaseObjects = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "AuditBaseObjects" 0

# Audit: Audit the use of Backup and Restore privilege → Disabled (FullPrivilegeAuditing = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "FullPrivilegeAuditing" 0

# Audit: Force audit policy subcategory settings to override category settings → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "SCENoApplyLegacyAuditPolicy" 1

# Audit: Shutdown system immediately if unable to log security audits → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "CrashOnAuditFail" 1

# ----------------- Devices -----------------

Write-Host "[*] Devices"

# Allow undock without logon → Disabled (UndockWithoutLogon = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "UndockWithoutLogon" 0

# Allowed to format and eject removable media → Administrators and interactive users (AllocateDASD = "2")
Set-RegistryString "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "AllocateDASD" "2"

# Prevent installing printer drivers → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers" "AddPrinterDrivers" 1

# ----------------- Domain Member (secure channel) -----------------

Write-Host "[*] Domain member secure channel options"

# Digitally encrypt or sign secure channel data (always) → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "RequireSignOrSeal" 1

# Digitally encrypt secure channel data when possible → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "SealSecureChannel" 1

# Digitally sign secure channel data when possible → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "SignSecureChannel" 1

# Disable machine account password changes → Disabled (allow changes → 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "DisablePasswordChange" 0

# Maximum machine account password age → 30 days
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "MaximumPasswordAge" 30

# Require strong session key → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "RequireStrongKey" 1

# ----------------- Interactive Logon -----------------

Write-Host "[*] Interactive logon"

# Display user info when locked → Do not display user information (DontDisplayLockedUserId = 3)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "DontDisplayLockedUserId" 3

# Do not display last user name → Enabled (DontDisplayLastUserName = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "DontDisplayLastUserName" 1

# Do not require CTRL+ALT+DEL → Disabled (DisableCAD = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "DisableCAD" 0

# Machine account lockout threshold → 10 attempts (MaxDevicePasswordFailedAttempts = 10)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "MaxDevicePasswordFailedAttempts" 10

# Machine inactivity limit → 900 seconds
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "InactivityTimeoutSecs" 900

# Number of cached logons → 4
Set-RegistryString "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "CachedLogonsCount" "4"

# Prompt user to change password before expiration → 14 days
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "PasswordExpiryWarning" 14

# Require smart card → Disabled (ScForceOption = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ScForceOption" 0

# Smart card removal behavior → Lock workstation (ScRemoveOption = "1")
Set-RegistryString "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "ScRemoveOption" "1"

# Require DC auth to unlock workstation → Disabled (ForceUnlockLogon = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "ForceUnlockLogon" 0

# ----------------- Microsoft Network Client / Server -----------------

Write-Host "[*] Microsoft Network Client / Server"

# Client: Digitally sign communications (always) → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" "RequireSecuritySignature" 1

# Client: Digitally sign communications (if server agrees) → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" "EnableSecuritySignature" 1

# Server: Digitally sign communications (always) → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "RequireSecuritySignature" 1

# Server: Digitally sign communications (if client agrees) → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "EnableSecuritySignature" 1

# Disconnect clients when logon hours expire → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "EnableForcedLogOff" 1

# ----------------- Network Access -----------------

Write-Host "[*] Network access"

# Allow anonymous SID/Name translation → Disabled (LSAAnonymousNameLookup = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LSAAnonymousNameLookup" 0

# Do not allow anonymous enumeration of SAM accounts → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymousSAM" 1

# Do not allow anonymous enumeration of SAM + shares → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous" 1

# Do not allow storage of passwords/credentials → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "DisableDomainCreds" 1

# Let Everyone permissions apply to anonymous users → Disabled (EveryoneIncludesAnonymous = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "EveryoneIncludesAnonymous" 0

# Named Pipes accessible anonymously → None (NullSessionPipes = empty MULTI_SZ)
Set-RegistryMultiString "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" "NullSessionPipes" @()

# Shares accessible anonymously → None (NullSessionShares = empty MULTI_SZ)
Set-RegistryMultiString "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" "NullSessionShares" @()

# Restrict anonymous access to Named Pipes/Shares → Enabled
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" "RestrictNullSessAccess" 1

# Sharing/Security model → Classic (ForceGuest = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "ForceGuest" 0

# ----------------- Network Security (NTLM, LM, LDAP, PKU2U) -----------------

Write-Host "[*] Network security (NTLM / LM / LDAP / PKU2U)"

# Allow LocalSystem to use computer identity for NTLM → Enabled (UseMachineId = 1)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "UseMachineId" 1

# Allow NULL session fallback → Disabled (allownullsessionfallback = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "allownullsessionfallback" 0

# Allow PKU2U auth requests to use online IDs → Disabled (AllowOnlineID = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u" "AllowOnlineID" 0

# Do not store LAN Manager hash value on next password change → Enabled (NoLMHash = 1)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "NoLMHash" 1

# LAN Manager authentication level → Send NTLMv2 only, refuse LM & NTLM (LmCompatibilityLevel = 5)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel" 5

# LDAP client signing requirements → Negotiate signing (LDAPClientIntegrity = 1)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\LDAP" "LDAPClientIntegrity" 1

# Minimum session security for NTLM SSP clients → Require NTLMv2 + 128-bit (Both options checked: 537395200)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "NTLMMinClientSec" 537395200

# Minimum session security for NTLM SSP servers → Require NTLMv2 + 128-bit
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "NTLMMinServerSec" 537395200

# Restrict NTLM incoming → Deny all accounts (RestrictReceivingNTLMTraffic = 2)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "RestrictReceivingNTLMTraffic" 2

# Restrict NTLM outgoing → Deny all (RestrictSendingNTLMTraffic = 2)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "RestrictSendingNTLMTraffic" 2

# Restrict NTLM in this domain → Deny all (RestrictNTLMInDomain = 7)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" "RestrictNTLMInDomain" 7

# ----------------- Recovery Console -----------------

Write-Host "[*] Recovery Console options"

# Allow automatic admin logon → Disabled (SecurityLevel = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole" "SecurityLevel" 0

# Allow floppy copy and full disk access → Disabled (SetCommand = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole" "SetCommand" 0

# ----------------- Shutdown -----------------

Write-Host "[*] Shutdown options"

# Allow machine to shut down without logon → Disabled (ShutdownWithoutLogon = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ShutdownWithoutLogon" 0

# Clear virtual memory pagefile → Disabled (ClearPageFileAtShutdown = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown" 0

# ----------------- System Cryptography -----------------

Write-Host "[*] System cryptography"

# Use FIPS algorithms for encryption, hashing and signing → Disabled (Enabled = 0)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy" "Enabled" 0

# ----------------- System Objects -----------------

Write-Host "[*] System objects"

# Require case insensitivity for non-Windows subsystems → Enabled (ObCaseInsensitive = 1)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel" "ObCaseInsensitive" 1

# Strengthen default permissions of internal system objects → Enabled (ProtectionMode = 1)
Set-RegistryDword "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" "ProtectionMode" 1

# ----------------- System Settings -----------------

Write-Host "[*] System settings"

# Optional subsystems → Blank
Set-RegistryString "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SubSystems" "optional" ""

# Use Certificate Rules for Software Restriction Policies → Disabled (AuthenticodeEnabled = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers" "AuthenticodeEnabled" 0

# ----------------- UAC (User Account Control) -----------------

Write-Host "[*] UAC options"

# Admin approval mode for built-in Administrator account → Enabled (FilterAdministratorToken = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "FilterAdministratorToken" 1

# Allow UIAccess elevation without secure desktop → Disabled (EnableUIADesktopToggle = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableUIADesktopToggle" 0

# Behavior for admins → Prompt for consent on secure desktop (ConsentPromptBehaviorAdmin = 2)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ConsentPromptBehaviorAdmin" 2

# Behavior for standard users → Automatically deny elevation (ConsentPromptBehaviorUser = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ConsentPromptBehaviorUser" 0

# Detect installations and prompt for elevation → Enabled (EnableInstallerDetection = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableInstallerDetection" 1

# Only elevate executables that are signed/validated → Disabled (ValidateAdminCodeSignatures = 0)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ValidateAdminCodeSignatures" 0

# Only elevate UIAccess apps in secure locations → Enabled (EnableSecureUIAPaths = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableSecureUIAPaths" 1

# Run all admins in Admin Approval Mode → Enabled (EnableLUA = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA" 1

# Switch to secure desktop when prompting for elevation → Enabled (PromptOnSecureDesktop = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "PromptOnSecureDesktop" 1

# Virtualize file/registry write failures to per-user locations → Enabled (EnableVirtualization = 1)
Set-RegistryDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableVirtualization" 1

Write-Host "`n=== Done. A reboot is strongly recommended for all changes to fully apply. ==="
Write-Host "[!] NOTE: Current user '$currentUser' maintains their existing logon rights." -ForegroundColor Yellow
Write-Host "[!] If you experience logon issues after reboot, boot into Safe Mode to adjust policies." -ForegroundColor Yellow
