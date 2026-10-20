# ================================
# User Rights Assignment Hardening
# ================================

Write-Host "[*] Applying User Rights Assignment..." -ForegroundColor Cyan

$inf = @"
[Unicode]
Unicode=yes

[Version]
signature="\$CHICAGO$"
Revision=1

[Privilege Rights]

; -------- Access Credential Manager as a trusted caller --------
SeTrustedCredManAccessPrivilege =

; -------- Access this computer from the network --------
SeNetworkLogonRight = *S-1-5-32-544

; -------- Act as part of the operating system --------
SeTcbPrivilege =

; -------- Add workstations to domain --------
SeMachineAccountPrivilege =

; -------- Adjust memory quotas for a process --------
SeIncreaseQuotaPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20

; -------- Allow log on locally --------
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545

; -------- Allow log on through Remote Desktop Services --------
SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555

; -------- Back up files and directories --------
SeBackupPrivilege = *S-1-5-32-544

; -------- Bypass traverse checking --------
SeChangeNotifyPrivilege =

; -------- Change the system time --------
SeSystemtimePrivilege = *S-1-5-32-544,*S-1-5-19

; -------- Change the time zone --------
SeTimeZonePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-32-545

; -------- Create a pagefile --------
SeCreatePagefilePrivilege = *S-1-5-32-544

; -------- Create a token object --------
SeCreateTokenPrivilege =

; -------- Create global objects --------
SeCreateGlobalPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6

; -------- Create permanent shared objects --------
SeCreatePermanentPrivilege =

; -------- Create symbolic links --------
SeCreateSymbolicLinkPrivilege = *S-1-5-32-544

; -------- Debug programs --------
SeDebugPrivilege = *S-1-5-32-544

; -------- Deny access to this computer from the network --------
SeDenyNetworkLogonRight = *S-1-5-32-546,*S-1-5-113

; -------- Deny log on as a batch job --------
SeDenyBatchLogonRight = *S-1-5-32-546

; -------- Deny log on as a service --------
SeDenyServiceLogonRight = *S-1-5-32-546

; -------- Deny log on locally --------
SeDenyInteractiveLogonRight = *S-1-5-32-546

; -------- Deny log on through RDP --------
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546,*S-1-5-113

; -------- Enable computer/user accounts to be trusted for delegation --------
SeEnableDelegationPrivilege =

; -------- Force shutdown from a remote system --------
SeRemoteShutdownPrivilege = *S-1-5-32-544

; -------- Generate security audits --------
SeAuditPrivilege = *S-1-5-19,*S-1-5-20

; -------- Impersonate a client --------
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6

; -------- Increase scheduling priority --------
SeIncreaseBasePriorityPrivilege = *S-1-5-32-544

; -------- Load and unload device drivers --------
SeLoadDriverPrivilege = *S-1-5-32-544

; -------- Lock pages in memory --------
SeLockMemoryPrivilege =

; -------- Log on as a batch job --------
SeBatchLogonRight = *S-1-5-32-544

; -------- Log on as a service --------
SeServiceLogonRight =

; -------- Manage auditing and security log --------
SeSecurityPrivilege = *S-1-5-32-544

; -------- Modify object label --------
SeRelabelPrivilege =

; -------- Modify firmware environment values --------
SeSystemEnvironmentPrivilege = *S-1-5-32-544

; -------- Perform volume maintenance --------
SeManageVolumePrivilege = *S-1-5-32-544

; -------- Profile single process --------
SeProfileSingleProcessPrivilege = *S-1-5-32-544

; -------- Profile system performance --------
SeSystemProfilePrivilege = *S-1-5-32-544,*S-1-5-80-479

; -------- Remove computer from docking station --------
SeUndockPrivilege = *S-1-5-32-544

; -------- Replace a process level token --------
SeAssignPrimaryTokenPrivilege = *S-1-5-19,*S-1-5-20

; -------- Restore files and directories --------
SeRestorePrivilege = *S-1-5-32-544

; -------- Shut down the system --------
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545

; -------- Synchronize directory service data --------
SeSyncAgentPrivilege = *S-1-5-32-544

; -------- Take ownership of files --------
SeTakeOwnershipPrivilege = *S-1-5-32-544

"@

# Write INF file
$path = "$env:TEMP\user_rights.inf"
$inf | Out-File -Encoding ASCII -FilePath $path

# Apply template
secedit /configure /db "$env:TEMP\secpol_ur.sdb" /cfg $path /areas USER_RIGHTS

gpupdate /force

Write-Host "[*] User Rights Assignment successfully applied." -ForegroundColor Green
