# CyberPatriot Windows manual checklist

## How to use

Work in order on Windows 11 or Windows Server 2022. Use the GUI, or enter the listed commands one at a time.
Open Run with `Win+R` and run administrative commands in an elevated shell. Replace placeholders with the real account names and paths.

- `[README]` depends on the scenario. Check the README before you change it.
- `[PAUSE]` can break access or destroy evidence. Finish the stated check first.
- `[DC]` applies to domain controllers only.

## 0. Read first

- [ ] **[PAUSE] Read the entire README and open every Desktop Forensics Question before changing the image.** Verify: each question has a saved answer or a recorded evidence location and preserved copy.
- [ ] Record the primary login, authorized admins and users, required services and apps, requested changes, and prohibitions. Verify: the notes match the README, including any linked page or PDF.
- [ ] Screenshot the README. Verify: the screenshot is readable.
- [ ] Screenshot the score report. Verify: the starting score and penalties are visible.
- [ ] Restore Windows Event Log if disabled after the evidence check above. Verify: the service is Running before exporting Security.
- [ ] Export Security in Event Viewer > Windows Logs > Security > Save All Events As. Verify: the saved `.evtx` opens and shows the original events.
- [ ] Identify the machine role. Verify: `systeminfo` and, on Server, Server Manager show the OS, domain membership, and installed roles.
- [ ] Open PowerShell, cmd, Registry Editor, Task Manager, Event Viewer, and Services. Verify: each opens. If blocked, use §7 after the evidence gate.

## 1. Users and groups

- [ ] **[PAUSE] Test a separate authorized admin login and elevation.** Verify: both work before changing accounts. Identify and protect the primary login, auto-login, last usable admin, scorer, and service and task identities.

### Accounts

Use `lusrmgr.msc` for local accounts and `dsa.msc` for domain users. On a DC, use AD for the roster.

- [ ] [README] Compare the full roster with the account list. Verify: `net user` and `Get-LocalUser`, or AD Users and Computers, account for look-alike names, trailing spaces, and hidden accounts.
- [ ] Read each account description for forensic clues. Verify: relevant descriptions are saved with the answers.
- [ ] [README] Disable confirmed unauthorized accounts. Verify: the accounts still exist with sign-in disabled. Never delete accounts.
- [ ] [README] Create each missing authorized user. Verify: the new account appears in the roster. For local users, use `net user "<name>" * /add` to enter the assigned password at a prompt.
- [ ] [README] Enable each authorized user listed as disabled. Verify: the account shows Enabled.

### Passwords and built-in accounts

- [ ] [README] Reset eligible user passwords to the assigned shared password. Verify: each reset succeeds. Use `net user "<name>" *` locally. Keep the primary and protected accounts out of routine resets.
  Use the configured DefaultPassword. Follow the README and effective password policy. For a 14-character minimum, use 14+ with upper/lowercase, digits, and symbols.
- [ ] [README] Require a password on eligible accounts. Verify: `net user "<name>"` shows Password required Yes after `net user "<name>" /passwordreq:yes`. For domain users, verify PasswordNotRequired is False.
- [ ] [README] Clear Password never expires on eligible accounts. Verify: the box stays cleared after reopening Properties. Preserve approved primary and service account exceptions.
- [ ] [README] Set User must change password at next logon only where requested. Verify: the flag is set on the named account.
- [ ] Disable built-in Guest using account properties or Accounts: Guest account status in Security Options. Verify: the RID-501 account is disabled even if renamed.
- [ ] [README] Disable built-in Administrator if unused and permitted. Verify: the RID-500 account is disabled and the separate authorized admin still elevates.

### Groups

- [ ] [README] Add missing authorized admins. Verify: the local Administrators list or the applicable AD group shows each member.
- [ ] [README] Remove unauthorized local Administrators members. Verify: `net localgroup Administrators` shows the approved grants. Use `net localgroup Administrators "<member>" /delete` to remove membership.
- [ ] [README] Correct membership in Remote Desktop Users, Backup Operators, Power Users, Remote Management Users, Event Log Readers, Hyper-V Administrators, and custom groups.
  Verify: each list matches the approved roles and required service identities.
- [ ] [README] Create each requested group. Verify: the group appears at the requested local or domain scope.
- [ ] [README] Add the requested group members. Verify: each named account appears in the correct group.

## 2. Account and local policy

- [ ] **[PAUSE] Check policy scope, working admin access, and current password age.** Verify: the recovery login works, required logon rights are recorded, and you can handle an expired primary password.

Open `secpol.msc` for local settings. [DC] Use `gpmc.msc` to edit the effective domain GPO. Use Default Domain Policy for domain password and lockout settings and the applicable DC GPO, typically Default Domain Controllers Policy, for DC rights and security options. In the GPO editor, open Computer Configuration > Policies > Windows Settings > Security Settings. Apply and verify effective settings in §7.

### Password and lockout policies

Open Account Policies. Use the README values where specified. Verify the effective local values with `net accounts` or the default domain policy with `Get-ADDefaultDomainPasswordPolicy`.

- [ ] Set Enforce password history to 24. Verify: the policy shows 24 remembered passwords.
- [ ] Set Maximum password age to 90 days. Verify: the effective value is 90 or the scenario value.
- [ ] Set Minimum password age to 5 days. Verify: the effective value is 5 or the scenario value.
- [ ] Set Minimum password length to 14. Verify: the effective minimum matches the README or the 14-character baseline.
- [ ] Enable Password must meet complexity requirements. Verify: the policy reads Enabled.
- [ ] Disable Store passwords using reversible encryption. Verify: the policy reads Disabled.
- [ ] Set Account lockout threshold to 10 invalid attempts. Verify: the threshold is 10.
- [ ] Set Account lockout duration to 30 minutes. Verify: the duration is 30.
- [ ] Set Reset account lockout counter after to 30 minutes. Verify: the interval is 30.
- [ ] [README] Review any exemption for the primary account. Verify: current password age and the scenario permit the next sign-in. Use Password never expires only for an approved exception.

### Audit policy

Use Advanced Audit Policy Configuration in the effective GPO if it sets these subcategories.

- [ ] Enable Audit: Force audit policy subcategory settings to override audit policy category settings. Verify: Local Policies > Security Options shows Enabled.
- [ ] Enable Success and Failure for audit subcategories, subject to the README. Verify: `auditpol /get /category:*` shows both after refresh.
  For a direct local change, use `auditpol /set /category:* /success:enable /failure:enable`.

### User Rights Assignment: access and logon

Open Local Policies > User Rights Assignment. Preserve approved dependencies and check required access after changing a right.

- [ ] [README] Set Access this computer from the network to Administrators and Authenticated Users, plus Enterprise Domain Controllers on a DC. Verify: approved remote access works and Everyone is absent unless required.
- [ ] Review Log on as a service. Verify: required service identities retain access and unexpected users are absent.
- [ ] Review Log on as a batch job. Verify: required task identities retain access and unexpected users are absent.
- [ ] Add Guests to Deny access to this computer from the network. Verify: Guests appears without blocking required users.
- [ ] Add Guests to Deny log on locally. Verify: Guests appears without blocking required users.
- [ ] Add Guests to Deny log on as a batch job. Verify: Guests appears without blocking required tasks.
- [ ] Add Guests to Deny log on as a service. Verify: Guests appears without blocking required services.
- [ ] Add Guests to Deny log on through Remote Desktop Services. Verify: Guests appears and approved RDP users can connect where required.

### User Rights Assignment: elevated privileges

- [ ] Clear Access Credential Manager as a trusted caller. Verify: the effective assignment is empty.
- [ ] Clear Act as part of the operating system. Verify: the effective assignment is empty.
- [ ] Clear Create a token object. Verify: the effective assignment is empty.
- [ ] Clear Create permanent shared objects. Verify: the effective assignment is empty.
- [ ] Set Enable computer and user accounts to be trusted for delegation to empty, or Administrators on a DC. Verify: the list matches the machine role.
- [ ] Restrict Debug programs to Administrators. Verify: the list shows Administrators only.
- [ ] Restrict Load and unload device drivers to Administrators. Verify: the list shows Administrators only.
- [ ] Restrict Manage auditing and security log to Administrators. Verify: the list shows Administrators only.
- [ ] Restrict Modify firmware environment values to Administrators. Verify: the list shows Administrators only.

### User Rights Assignment: system and backup

- [ ] Restrict Take ownership of files or other objects to Administrators. Verify: the list shows Administrators only.
- [ ] Restrict Force shutdown from a remote system to Administrators. Verify: the list shows Administrators only.
- [ ] Restrict Create a pagefile to Administrators. Verify: the list shows Administrators only.
- [ ] Restrict Back up files and directories to Administrators and Backup Operators. Verify: both groups appear and approved backups still work.
- [ ] Restrict Restore files and directories to Administrators and Backup Operators. Verify: both groups appear.
- [ ] [DC] Restrict Add workstations to domain to Administrators. Verify: the effective right lists Administrators only.

### Security Options: accounts, devices, and logon

Open Local Policies > Security Options. See §1 for Guest and §3 for UAC and SMB signing.

- [ ] Enable Accounts: Limit local account use of blank passwords to console logon only. Verify: Enabled.
- [ ] Disable Devices: Allow undock without having to log on, if present. Verify: Disabled.
- [ ] Enable Devices: Prevent users from installing printer drivers. Verify: Enabled.
- [ ] Disable Interactive logon: Do not require CTRL+ALT+DEL. Verify: sign-in requires CTRL+ALT+DEL.
- [ ] Enable Interactive logon: Don't display last signed-in. Verify: the sign-in screen omits the last username.
- [ ] Set Interactive logon: Display user information when the session is locked to Do not display user information. Verify: the lock screen hides it.
- [ ] Set Interactive logon: Machine inactivity limit to 900 seconds. Verify: the session locks after 15 idle minutes.
- [ ] [README] Set Interactive logon: Machine account lockout threshold to 10 only with verified recovery access, including the BitLocker recovery key where applicable. Verify: the setting reads 10.
- [ ] Set Interactive logon: Prompt user to change password before expiration to 14 days. Verify: the setting reads 14.

### Security Options: Network access

- [ ] Disable Allow anonymous SID/Name translation. Verify: Disabled.
- [ ] Enable Do not allow anonymous enumeration of SAM accounts. Verify: Enabled where applicable.
- [ ] Enable Do not allow anonymous enumeration of SAM accounts and shares. Verify: Enabled where applicable.
- [ ] [README] Enable Do not allow storage of passwords and credentials for network authentication. Verify: Enabled and required credential-dependent workflows still work.
- [ ] Disable Let Everyone permissions apply to anonymous users. Verify: Disabled.
- [ ] [README] Clear Named Pipes that can be accessed anonymously. Verify: the list is empty or holds only required entries.
- [ ] [README] Clear Shares that can be accessed anonymously. Verify: the list is empty or holds only required entries.
- [ ] Enable Restrict anonymous access to Named Pipes and Shares. Verify: Enabled and approved access still works.
- [ ] [README] Restrict clients allowed to make remote calls to SAM to Administrators: Allow, where compatible. Verify: the security descriptor and approved remote administration.
- [ ] Set Sharing and security model for local accounts to Classic. Verify: local users authenticate as themselves.

### Security Options: Network security

- [ ] Enable Allow Local System to use computer identity for NTLM. Verify: Enabled.
- [ ] Disable Allow LocalSystem NULL session fallback. Verify: Disabled.
- [ ] Disable Allow PKU2U authentication requests to this computer to use online identities. Verify: Disabled.
- [ ] Enable Do not store LAN Manager hash value on next password change. Verify: Enabled.
- [ ] Enable Force logoff when logon hours expire. Verify: Enabled.
- [ ] [README] Set LAN Manager authentication level to Send NTLMv2 response only. Refuse LM & NTLM. Verify: the setting and required client authentication.
- [ ] [README] Set Restrict NTLM: Incoming NTLM traffic to Deny all accounts only on a standalone workstation with no required SMB, RDP, or other NTLM dependencies. Verify: permitted logons and apps still work.
- [ ] [README] Set Restrict NTLM: Outgoing NTLM traffic to remote servers to Deny all under the same conditions. Verify: required outbound authentication still works.

### Security Options: audit, recovery, and objects

- [ ] Disable Audit: Shut down system immediately if unable to log security audits. Verify: Disabled.
- [ ] Disable Recovery console: Allow automatic administrative logon, if present. Verify: Disabled.
- [ ] Disable Recovery console: Allow floppy copy and access to all drives and all folders, if present. Verify: Disabled.
- [ ] Disable Shutdown: Allow system to be shut down without having to log on. Verify: Disabled.
- [ ] [README] Set System cryptography: Force strong key protection for user keys stored on the computer to User is prompted when the key is first used. Verify: the setting and required key use.
- [ ] Enable System objects: Require case insensitivity for non-Windows subsystems. Verify: Enabled.
- [ ] Enable System objects: Strengthen default permissions of internal system objects. Verify: Enabled.

## 3. Defensive settings

- [ ] **[PAUSE] Confirm console recovery and record the active firewall profile, required rules, remote access, and storage recovery details.** Verify: a permitted client can reach each required service before changes.

### Firewall

Open `wf.msc` > Windows Defender Firewall Properties. Apply to Domain, Private, and Public.

- [ ] Turn on all profiles with inbound Block and outbound Allow. Verify: all three profiles show those settings in `Get-NetFirewallProfile -PolicyStore ActiveStore`.
  `Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow`
- [ ] Enable logging of dropped packets on each profile. Verify: Log dropped packets is Yes for all three.
- [ ] Enable logging of successful connections on each profile. Verify: Log successful connections is Yes for all three.
- [ ] Set each profile's log size limit to 16384 KB. Verify: all three limits show 16384.
- [ ] [README] Disable confirmed unwanted inbound allow rules. Inspect rules for nc.exe, ports 4444/1337/31337, and executables in user folders. Verify: the rules are disabled and required access works.

### Microsoft Defender

Open Windows Security > Virus & threat protection. If managed or passive, check the effective policy and required antivirus before changing it.

- [ ] Enable real-time protection. Verify: `Get-MpComputerStatus` reports RealTimeProtectionEnabled as True when Defender is the active antivirus.
- [ ] Enable cloud-delivered protection. Verify: Windows Security shows On where available.
- [ ] [README] Enable automatic sample submission. Verify: Windows Security shows On or the permitted managed setting.
- [ ] Enable tamper protection where supported. Verify: `Get-MpComputerStatus` reports IsTamperProtected as True.
- [ ] [README] Remove unapproved path, process, and extension exclusions in Manage settings > Exclusions. Verify: `Get-MpPreference` lists only approved exclusions.
- [ ] Disable Turn off Microsoft Defender Antivirus in Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus. Verify: the policy reads Disabled and Defender is active where expected.
- [ ] Disable Turn off real-time protection under that policy folder's Real-time Protection. Verify: the policy reads Disabled and real-time protection is active.
- [ ] [README] Update security intelligence in Protection updates. Verify: the version and update time are current.
- [ ] Run a Quick scan. Verify: Windows Security records completion. Run a Full scan if time permits and verify its result.

### Reputation and exploit protection

Open Windows Security > App & browser control.

- [ ] Enable potentially unwanted app blocking under Reputation-based protection. Verify: PUA blocking is on.
- [ ] Set SmartScreen to Warn or Block as the scenario requires. Verify: the effective policy matches §7 and the README.
- [ ] Review Exploit protection > System settings for DEP, Bottom-up ASLR, SEHOP, and CFG. Verify: required apps run before changing Mandatory ASLR or DEP. Leave boot settings alone on encrypted or unverified drives.

### UAC

Open Local Policies > Security Options > User Account Control.

- [ ] Enable Admin Approval Mode for the Built-in Administrator account. Verify: Enabled.
- [ ] Disable Allow UIAccess applications to prompt for elevation without using the secure desktop. Verify: Disabled.
- [ ] Set administrator elevation prompts to Prompt for consent on the secure desktop. Verify: an authorized admin gets that prompt.
- [ ] Set standard-user elevation prompts to Automatically deny elevation requests. Verify: the policy shows that value.
- [ ] Enable Detect application installations and prompt for elevation. Verify: Enabled.
- [ ] Enable Only elevate UIAccess applications that are installed in secure locations. Verify: Enabled.
- [ ] Enable Run all administrators in Admin Approval Mode. Verify: Enabled and the approved admin can elevate after any required restart.
- [ ] Enable Switch to the secure desktop when prompting for elevation. Verify: an admin consent prompt uses the secure desktop.
- [ ] Enable Virtualize file and registry write failures to per-user locations. Verify: Enabled.
- [ ] [README] Enable Only elevate executables that are signed and validated after app updates, if permitted. Verify: every required installer and admin tool still elevates.

### RDP and Remote Assistance

Open `SystemPropertiesRemote.exe` on Desktop Experience. Apply the corresponding policies in §7 where managed.

- [ ] [README] Turn off Remote Desktop if unused and console access works. Verify: Remote Desktop shows Off and console sign-in still works.
- [ ] [README] Require Network Level Authentication if RDP is needed. Verify: the Remote tab requires NLA and a fresh authorized client connects.
- [ ] [README] Turn off Remote Assistance if unused. Verify: Allow Remote Assistance connections to this computer is unchecked and both §7 policies are Disabled.

### SMB and legacy features

- [ ] [README] Disable SMBv1 server support. Verify: `Get-SmbServerConfiguration` shows EnableSMB1Protocol False and approved clients connect over SMB 2 or 3.
  `Set-SmbServerConfiguration -EnableSMB1Protocol $false`
- [ ] [README] Remove SMB 1.0/CIFS client and server features if installed and unused. Verify: both components are off in Windows Features or Server Manager after any approved restart.
- [ ] [README] Enable Microsoft network client: Digitally sign communications (always) in Security Options. Verify: `Get-SmbClientConfiguration` shows RequireSecuritySignature True.
- [ ] [README] Enable Microsoft network server: Digitally sign communications (always) in Security Options. Verify: `Get-SmbServerConfiguration` shows RequireSecuritySignature True and approved clients connect.
- [ ] Disable Microsoft network client: Send unencrypted password to third-party SMB servers. Verify: Disabled in Security Options.
- [ ] Enable Microsoft network server: Disconnect clients when logon hours expire. Verify: Enabled in Security Options.
- [ ] [README] Remove PowerShell 2.0 if present. Verify: its feature is off and normal Windows PowerShell still opens.
- [ ] [README] Remove Telnet Client if present and unused. Verify: its feature is off.
- [ ] [README] Remove TFTP Client if present and unused. Verify: its feature is off.

### Session and recovery

- [ ] Turn off AutoPlay in Settings > Bluetooth & devices > AutoPlay where available. Verify: Off and the §7 policy agrees.
- [ ] [README] Turn off unneeded automatic logon in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` after confirming interactive sign-in. Verify: `AutoAdminLogon` is the string `0`.
- [ ] [README] Remove the `DefaultPassword` value from that key after disabling unneeded auto-logon and securing any evidence. Verify: the value is absent. Keep the assigned shared account password.
- [ ] [README] Enable Windows Recovery Environment where supported. Verify: `reagentc /info` reports Enabled after `reagentc /enable`.

## 4. Services and role checks

- [ ] **[PAUSE] Match each required role to its services, dependencies, ports, and logon identities.** Verify: the required workflow works from an authorized client before changing it.

### Services

Open `services.msc` and sort by Startup Type. For each unused service below, stop it and set Startup type to Disabled only after checking dependencies and the README. Use the current service configuration and the role's requirements for startup type.

- [ ] [README] Disable World Wide Web Publishing (W3SVC) and IIS Admin where present if no role needs them. Verify: each changed service is Stopped and Disabled.
- [ ] [README] Disable Microsoft FTP Service (FTPSVC) if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Telnet if unused and present. Verify: Stopped and Disabled.
- [ ] [README] Disable SNMP if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Simple TCP/IP Services if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Remote Registry if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Routing and Remote Access if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Print Spooler if printing is unnecessary. Verify: Stopped and Disabled.

### Other unused services

- [ ] [README] Disable Internet Connection Sharing if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable SSDP Discovery if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable UPnP Device Host if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Bluetooth Audio Gateway if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Microsoft iSCSI Initiator if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Remote Access Auto Connection Manager if unused. Verify: Stopped and Disabled.
- [ ] [README] Disable Windows Media Player Network Sharing if unused. Verify: Stopped and Disabled.

### Required services and recovery

- [ ] Restore Windows Event Log if disabled. Verify: Automatic and Running.
- [ ] Restore Windows Defender Firewall if disabled. Verify: Automatic and Running.
- [ ] Restore Base Filtering Engine if disabled. Verify: Automatic and Running.
- [ ] Restore Microsoft Defender Antivirus if disabled and required. Verify: the expected startup type and running state for the active antivirus setup.
- [ ] Restore DHCP Client if disabled and required. Verify: expected startup and a valid lease on DHCP interfaces.
- [ ] Restore DNS Client if disabled and required. Verify: expected startup and successful name resolution.
- [ ] Restore Security Center if disabled on Windows 11. Verify: the expected startup type and visible provider status in Windows Security.
- [ ] [README] Restore each required service, including Server for SMB sharing. Verify: expected startup type, running state, and a working workflow.
- [ ] [README] Restore Windows Update if disabled and updates are permitted. Verify: the service starts on demand and a scan runs.
- [ ] [README] Set approved failure recovery under service Properties > Recovery to Restart the Service. Verify: the intended failure actions appear on reopening Properties.

### IIS and IIS FTP

Open `inetmgr`. Retest the actual hostname, bindings, app pages, sign-in, and required uploads after each change. For FTP, retest a permitted client's login and transfer.

- [ ] Disable Directory Browsing on each applicable site. Verify: a directory without a default document does not list files.
- [ ] Set Error Pages to Detailed errors for local requests only. Verify: a remote test gets a generic error.
- [ ] Enable site logging. Verify: a new request appears in the site log.
- [ ] [README] Limit Anonymous Authentication to sites or paths that need it. Verify: public and protected pages behave as required.
- [ ] Remove `X-Powered-By` in HTTP Response Headers. Verify: the response no longer contains it.
- [ ] [README] Remove broad Everyone or Users Write/Full Control from web roots, share folders, and program folders in Properties > Security. Verify: effective access keeps required app pool and user permissions.
- [ ] [README] Disable Anonymous under FTP Authentication. Verify: anonymous login fails and the required login works.
- [ ] [README] Set FTP SSL Settings to Require SSL when a valid certificate and compatible clients are ready. Verify: a required TLS transfer works.

### RDP and SMB

- [ ] [README] Retest required RDP from an authorized client. Verify: a fresh login reaches the desktop with NLA, High encryption policy, and the expected firewall scope.
- [ ] [README] Remove unapproved shares in `fsmgmt.msc`, including custom names ending in `$`. Verify: `Get-SmbShare` omits them and preserves `ADMIN$`, drive shares such as `C$`, `IPC$`, `NETLOGON`, `SYSVOL`, and required shares.
- [ ] [README] Create each requested share with its exact name, path, and permissions. Verify: `Get-SmbShareAccess -Name "<share>"` shows the intended grants and NTFS access agrees.
- [ ] [README] Remove broad Everyone Full Control or Change from share permissions unless explicitly required. Verify: a permitted client reads and writes only as intended.
- [ ] [README] Test required SMB 3.1.1 or SMB over QUIC before and after changes. Verify: supported editions, effective configuration, actual dialect or transport, and client read/write access. Server 2022 supports hosting SMB over QUIC on Datacenter: Azure Edition. [Microsoft SMB features](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-feature-descriptions)

### DNS and SQL Server

In `dnsmgmt.msc`, retest required records from a client after each change. For SQL, retest an approved login, query, and application workflow after each change.

- [ ] [README] Disable unneeded DNS zone transfers or limit them to listed servers in zone Properties > Zone Transfers. Verify: only authorized secondaries transfer the zone.
- [ ] [README] Set Dynamic updates to Secure only on applicable AD-integrated zones. Verify: an approved client registers successfully.
- [ ] [README] Set recursion in server Properties > Advanced to the required behavior. Verify: clients resolve required internal and external names through their intended resolvers.
- [ ] Inspect `ServerLevelPluginDll` under `HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters`. Verify: any configured DLL is accounted for. Use §6 for a confirmed malicious entry.
- [ ] [README] Disable `sa` in SSMS once another SQL sysadmin works. Verify: `sa` is disabled and the alternate sysadmin still connects.
- [ ] [README] Correct blank or weak SQL login passwords. Verify: required logins and dependent services authenticate with the approved credentials.
- [ ] [README] Reconcile SQL logins with the roster and application identities. Verify: only authorized logins can connect.
- [ ] [README] Disable `xp_cmdshell` if unused. Verify: `sys.configurations` shows `value_in_use` of `0` for `xp_cmdshell`.
- [ ] [README] Use Windows-only authentication unless mixed mode is required. Verify: the selected mode and a fresh application login after any approved SQL restart.

### OpenSSH and MySQL

- [ ] [README] Set `PermitEmptyPasswords no` in `%ProgramData%\ssh\sshd_config`. Verify: `sshd -t` accepts the file.
- [ ] [README] Restrict OpenSSH logins with `AllowUsers`, `AllowGroups`, or `DenyGroups` as appropriate. Verify: allowed users connect and disallowed users fail. Windows OpenSSH does not use `PermitRootLogin` or support `X11Forwarding`. [Microsoft OpenSSH configuration](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)
- [ ] [README] Set `PasswordAuthentication` as required. Verify: `sshd -t` accepts the file and the approved authentication method works after an authorized sshd restart.
- [ ] [README] Bind MySQL to `127.0.0.1` with `bind-address=127.0.0.1` in the active `my.ini` if remote clients are unnecessary. Verify: the listener is local and the application connects.
- [ ] [README] Set `local-infile=0` in the active MySQL server config. Verify: `SHOW VARIABLES LIKE 'local_infile';` reports OFF after applying it.
- [ ] [README] Lock each unauthorized anonymous MySQL account. Use `ALTER USER ''@'<host>' ACCOUNT LOCK;` where supported. Verify: anonymous login fails and required accounts still connect.
- [ ] [README] Set the approved MySQL root password if unset or weak. Verify: the approved administrative login works.

### PHP and Apache

Edit the active `php.ini` or `httpd.conf`. Validate Apache with `httpd -t` before a reload. Retest required pages after applying each change.

- [ ] Set `expose_php = Off`. Verify: responses omit the PHP version header.
- [ ] Set `display_errors = Off`. Verify: remote users do not see PHP errors.
- [ ] Set `allow_url_include = Off` where supported. Verify: the active PHP configuration shows Off.
- [ ] [README] Set `allow_url_fopen = Off` if the site does not need URL wrappers. Verify: the effective value and required workflows.
- [ ] [README] Add unused exec-type functions to `disable_functions`. Verify: the active PHP configuration lists them and the site works.
- [ ] Remove the `Indexes` option from applicable Apache directory blocks. Use `Options -Indexes` in a relative Options list. Verify: directory listings are off.
- [ ] Set `ServerTokens Prod`. Verify: the Server header omits the version.
- [ ] Set `ServerSignature Off`. Verify: generated pages omit the server signature.
- [ ] Set `TraceEnable Off`. Verify: TRACE requests are rejected.

### FileZilla and browsers

- [ ] [README] Set the FileZilla Client minimum TLS version to 1.3 if the installed version offers it and required servers support it. Verify: a required FTPS transfer negotiates TLS 1.3.
- [ ] [README] Disable anonymous access in FileZilla Server. Verify: anonymous login fails and approved login works.
- [ ] [README] Require TLS in FileZilla Server for required FTPS. Verify: an approved TLS transfer works and plain FTP is rejected where prohibited.
- [ ] [README] Review pop-up blocking, HTTPS-only mode, Safe Browsing or its browser equivalent, and password saving for each required profile. Verify: allowed exceptions work and Firefox `about:policies` shows the expected active policies without errors.

## 5. Updates

- [ ] **[PAUSE] Check the README for patch, app-update, and upgrade restrictions.** Verify: the permitted update scope is recorded. Get approval before restarting.

### Windows

- [ ] [README] Review Configure Automatic Updates under Computer Configuration > Administrative Templates > Windows Components > Windows Update. Verify: option 3, Auto download and notify for install, if called for, and check effective GPO, MDM, and deadline settings. [Microsoft Windows Update settings](https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings)
- [ ] [README] Disable Remove access to use all Windows Update features if updates are permitted. Verify: approved users can open Windows Update and check for updates.
- [ ] [README] Start approved Windows updates in Settings > Windows Update or Server's SConfig. Verify: Update History or the server update tool records the result. Record any pending reboot.

### Applications

- [ ] [README] Update required apps through their updater or the vendor's site. Verify: the installed version and a successful launch. Check browsers, Notepad++, 7-Zip, LibreOffice, FileZilla, VLC, and any required Wireshark install.
- [ ] [README] Enable automatic updates in each required app where permitted and supported. Verify: its update settings show the expected state.

## 6. Unwanted software, prohibited files, and malware

- [ ] **[PAUSE] Finish and save forensics before manual removal.** Verify: each answer is saved, evidence and rollback copies are readable, and the README permits each removal.

### Software and files

- [ ] [README] Disable unauthorized accounts found during cleanup as in §1. Verify: the accounts still exist and sign-in is disabled. Never delete accounts.
- [ ] Inventory apps in `appwiz.cpl`, Settings > Apps, Store apps, `C:\Program Files`, `C:\Program Files (x86)`, and each user's `AppData\Local\Programs`. Verify: the review includes portable tools without uninstall entries.
- [ ] [README] Uninstall confirmed prohibited apps by hand. Verify: they are gone and required apps still launch. Check games, Wireshark, Nmap, John, Cain, Ophcrack, Hashcat, TightVNC, TeamViewer, AnyDesk, P2P clients, CCleaner, and unapproved development tools.
- [ ] Show Hidden items and File name extensions in File Explorer > View > Show. Verify: hidden entries and extensions appear.
- [ ] Search every profile, Public, and other fixed volumes for prohibited media and tool archives. Verify: the list covers `*.mp3`, `*.mp4`, `*.wav`, `*.avi`, `*.mov`, `*.flac`, `*.zip`, `*.7z`, and `*.rar` where relevant.
- [ ] [README] Remove confirmed prohibited files by hand, including portable tools, plaintext password lists, and prohibited PII spreadsheets. Verify: repeat the search and check the Recycle Bin for confirmed copies.

### Processes and persistence

- [ ] Map listeners to processes using `netstat -ano` or `Get-NetTCPConnection -State Listen`. Verify: Task Manager > Details accounts for each PID and its executable path.
- [ ] Inspect service executables in `services.msc` > Properties. Verify: odd names and paths in Users, Temp, or ProgramData have an owner and purpose.
- [ ] Inspect tasks in `taskschd.msc`, including Microsoft folders. Verify: actions in user folders or Temp match a required task or a documented finding.
- [ ] Inspect startup entries in Task Manager, the HKLM and HKCU `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` and `RunOnce` keys, and `shell:startup` and `shell:common startup`.
  Verify: every suspect entry is tied to a recorded launcher and path.
- [ ] Inspect suspect executables and launchers. Verify: the evidence includes path, hash, signer, timestamps, and trigger. Check `nc.exe`, `ncat`, `tini.exe`, Mimikatz, shell/backdoor names, and misplaced PS1, BAT, or VBS files.
- [ ] [README] Disable confirmed malicious persistence by hand after backup. Verify: its task, service, or startup entry cannot relaunch it and required workflows still work.
- [ ] Stop the confirmed malicious process in Task Manager. Verify: its PID and listener are gone.
- [ ] [README] Remove the confirmed malicious payload by hand. Verify: the file is gone and neither the process nor listener returns.

### Registry and system repair

Export the affected key in Registry Editor before editing. Preserve the original data with the evidence.

- [ ] [README] Restore altered Winlogon `Shell` to `explorer.exe` for a standard desktop. Verify: the value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` and an approved fresh login.
- [ ] [README] Restore altered Winlogon `Userinit` to `C:\Windows\System32\userinit.exe,` on a standard C: install. Verify: the path matches the Windows installation and the trailing comma is present.
- [ ] Remove confirmed malicious `Debugger` values from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>`, including `sethc.exe` and `utilman.exe`. Verify: the malicious value is absent.
- [ ] [README] Clear a malicious `AppInit_DLLs` list in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`. Verify: the list is empty unless needed. Check the 32-bit registry view as well.
- [ ] [README] Remove a confirmed malicious DNS `ServerLevelPluginDll` value after export. Verify: the value is absent and approved clients resolve required names after any authorized service restart.
- [ ] Repair replaced accessibility binaries with `sfc /scannow` after evidence capture. Verify: SFC finishes and `sethc.exe` and `utilman.exe` in `%SystemRoot%\System32` have valid Microsoft signatures.

## 7. Group Policy and blocked tools

- [ ] **[PAUSE] Identify the winning policies before editing or refreshing them.** Verify: the affected users or machines, required apps, and working recovery access are recorded.

Use `gpedit.msc` for local policy and `gpmc.msc` for domain policy. Open Computer Configuration > Administrative Templates unless a row specifies User. Check `gpresult /h "%TEMP%\gp.html" /f` from cmd for the applied scope and source.

### Computer policy: authentication and network

- [ ] [README] Set System > Credentials Delegation > Encryption Oracle Remediation to Enabled, Force Updated Clients. Verify: the setting and a fresh required RDP login.
- [ ] [README] Enable System > Local Security Authority > Configure LSASS to run as a protected process where supported. Verify: the policy and required authentication after any approved reboot.
- [ ] Disable MS Security Guide > WDigest Authentication if the template is present. Verify: Disabled.
- [ ] Disable MS Security Guide > Configure SMB v1 server if the template is present. Verify: Disabled and §3's SMB check passes.
- [ ] Enable Network > DNS Client > Turn off multicast name resolution. Verify: Enabled and required DNS lookups still work.
- [ ] [README] Disable Network > Lanman Workstation > Enable insecure guest logons. Verify: Disabled and approved shares open.

### Computer policy: RDP and Remote Assistance

Open Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security for RDP settings.

- [ ] [README] Enable Require user authentication for remote connections by using Network Level Authentication. Verify: an approved NLA client connects.
- [ ] [README] Enable Set client connection encryption level with High Level. Verify: the effective policy shows High and the required client connects.
- [ ] [README] Enable Always prompt for password upon connection. Verify: the required sign-in workflow still works.
- [ ] [README] Disable System > Remote Assistance > Configure Offer Remote Assistance. Verify: Disabled.
- [ ] [README] Disable System > Remote Assistance > Configure Solicited Remote Assistance. Verify: Disabled.

### Computer policy: Windows components

- [ ] Enable Windows Components > AutoPlay Policies > Turn off AutoPlay for All drives. Verify: the scope shows All drives.
- [ ] Enable Windows Components > AutoPlay Policies > Set the default behavior for AutoRun with Do not execute any autorun commands. Verify: the policy shows that option.
- [ ] Disable Windows Components > File Explorer > Turn off Data Execution Prevention for Explorer. Verify: Disabled.
- [ ] Enable Windows Components > Credential User Interface > Do not display the password reveal button. Verify: the reveal button is absent where the policy applies.
- [ ] Disable Windows Components > Credential User Interface > Enumerate administrator accounts on elevation. Verify: the prompt does not list admin accounts.
- [ ] [README] Set Windows Components > Windows Defender SmartScreen > Explorer > Configure Windows Defender SmartScreen to Enabled, Warn and prevent bypass. Verify: the effective policy shows that option.
- [ ] Disable Windows Components > Windows Installer > Always install with elevated privileges in Computer Configuration. Verify: Disabled.
- [ ] Disable Windows Components > Windows Installer > Always install with elevated privileges in User Configuration. Verify: Disabled for the affected users.

### Computer policy: logon and process auditing

- [ ] Enable System > Logon > Do not enumerate connected users on domain-joined computers. Verify: the effective policy is Enabled where applicable.
- [ ] Enable System > Logon > Turn off picture password sign-in. Verify: the sign-in option is unavailable.
- [ ] [README] Disable System > Logon > Turn on convenience PIN sign-in. Verify: Disabled and an approved sign-in method works.
- [ ] Enable System > Audit Process Creation > Include command line in process creation events. Verify: a new Security event 4688 includes a command line when Audit Process Creation success auditing is on.

### Blocked tools and policy refresh

- [ ] Scan Administrative Templates > All Settings in both Computer and User Configuration. Verify: unexpected restrictions on Task Manager, regedit, cmd, Defender, firewall, or updates are accounted for.
- [ ] Disable User Configuration > Administrative Templates > System > Prevent access to the command prompt. Verify: cmd opens for the affected user.
- [ ] Disable User Configuration > Administrative Templates > System > Prevent access to registry editing tools. Verify: regedit opens for the affected user.
- [ ] Disable User Configuration > Administrative Templates > System > Ctrl+Alt+Del Options > Remove Task Manager. Verify: Task Manager opens.
- [ ] Disable unapproved page-hide policies under Computer Configuration > Administrative Templates > Windows Components > Windows Security. Verify: the required pages open.
- [ ] Restore an approved tool through Registry Editor if policy editing is unavailable and regedit still opens. Verify: the corresponding single value is absent from the affected user's key after export.
  Remove `DisableTaskMgr` or `DisableRegistryTools` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System`, or `DisableCMD` under `HKCU\Software\Policies\Microsoft\Windows\System`. Inspect matching HKLM locations for planted values.
- [ ] Diagnose blocked Windows PowerShell using `%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` if available. Verify: the shell opens and Windows Components > Windows PowerShell > Turn on Script Execution matches policy. Execution policy controls script execution.
- [ ] Refresh policy with `gpupdate /force` after reviewing scope. Verify: winning settings, effective audit policy, required workflows, and score. Defer any requested logoff or restart until approved.

## 8. Active Directory [DC]

- [ ] **[PAUSE] Confirm a working authorized domain admin login and record the pre-change AD, DNS, and replication state.** Verify: recovery access works. Protect krbtgt, machine accounts, and required scorer and service identities.

### Privileged groups and GPOs

Open `dsa.msc` > View > Advanced Features. Use `gpmc.msc` for GPOs.

- [ ] [README] Reconcile privileged groups, including Domain Admins, Enterprise Admins, Schema Admins, Administrators, DnsAdmins, Account Operators, Server Operators, Backup Operators, Print Operators, and Group Policy Creator Owners.
  Verify: direct and nested memberships match authorized grants. Inspect primary groups where relevant. Preserve required built-in and recovery memberships.
- [ ] [README] Clear unauthorized Managed By entries on privileged groups. Verify: the manager and delegated membership-write permissions match the approved configuration.
- [ ] [README] Remove unauthorized directory replication rights from the domain root under Properties > Security > Advanced. Verify: Replicating Directory Changes, Changes All, and Changes In Filtered Set remain only where authorized.
- [ ] Inspect each custom GPO's Settings and scope. Verify: approved settings win for the intended users and computers. Use §2 for password, lockout, rights, and security options.
- [ ] [README] Create each requested OU. Verify: its name and location match the README.
- [ ] [README] Move each requested user to the correct OU. Verify: its distinguished name and resulting GPO scope. Create domain groups and memberships as requested in §1.

### Account properties and delegation

- [ ] Clear Do not require Kerberos preauthentication on eligible users. Verify: the box is unchecked and approved logons work.
- [ ] Clear Store password using reversible encryption on eligible users. Verify: the box is unchecked.
- [ ] Clear Use only Kerberos DES encryption types on eligible users. Verify: the box is unchecked and required Kerberos logons work.
- [ ] [README] Mark eligible admin accounts Account is sensitive and cannot be delegated. Verify: the box is checked and approved admin workflows work.
- [ ] [README] Remove unneeded delegation from user and member-computer accounts. Verify: the Delegation tab shows Do not trust where applicable and approved service delegation still works.

### Directory settings

- [ ] [README] Disable anonymous LDAP operations in `adsiedit.msc` > Configuration > CN=Services > CN=Windows NT > CN=Directory Service. Verify: the seventh character of `dSHeuristics` is `0` or absent.
  Preserve other characters. For example, change `0000002` to `0000000`.
- [ ] [README] Remove Anonymous Logon and Everyone from Pre-Windows 2000 Compatible Access where unneeded. Verify: both are absent and required lookups work.
- [ ] [README] Set `ms-DS-MachineAccountQuota` to `0` on the domain root in ADSI Edit. Verify: the attribute is 0 and approved join procedures still work.
- [ ] [README] Set Domain controller: LDAP server signing requirements to Require signing in the effective DC GPO after testing client compatibility. Verify: approved LDAP clients still bind and the effective policy reads Require signing.
- [ ] Retest domain health after AD changes. Verify: approved logons and DNS work, `dcdiag /test:Advertising` passes, and `repadmin /replsummary` shows no failures where partners exist.

## 9. Forensics techniques

- [ ] **[PAUSE] Work from saved evidence before touching a live item that could change.** Verify: source paths, timestamps, and exported logs are recorded.

### Event logs

Use Filter Current Log in Event Viewer or filter the saved log. Check event fields and record ID before entering an answer.

- [ ] Filter Security for `4720`, `4726`, and `4781`. Verify: the target account for creation, deletion, or rename matches the question.
- [ ] Filter Security for `4732`. Verify: the member and local security group in the addition event.
- [ ] Filter Security for `4624` and `4625`. Verify: account, time, source, and logon type for successful or failed logons.
- [ ] Filter Security for `4688`. Verify: the new process path and command line if recorded.
- [ ] Filter System for `7045`. Verify: the installed service name, executable path, and identity.
- [ ] Filter Application by MsiInstaller. Verify: product name, event result, and time for the MSI action.

### Files, history, and identities

- [ ] Check user and service descriptions and hidden files. Verify: the saved clue includes the account, service, or full path.
- [ ] List alternate data streams on an NTFS file. Verify: the stream name and relevant contents. Use `Get-Item -LiteralPath "<file>" -Stream *` and `Get-Content -LiteralPath "<file>" -Stream "<stream>"`.
- [ ] List deep folders with `robocopy "<dir>" NUL /L /S`. Verify: the list contains the relevant path. Check access-denied errors and keep `/L` for listing only.
- [ ] Search by name with File Explorer, Everything if allowed, or `Get-ChildItem C:\ -Recurse -Force -Filter "*name*" -ErrorAction SilentlyContinue`. Verify: the exact match and path.
- [ ] Check PowerShell history in `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`. Verify: the relevant line and profile are recorded.
- [ ] Hash the evidence file with `Get-FileHash -LiteralPath "<file>" -Algorithm MD5` or the requested SHA1 or SHA256 algorithm. Verify: the copied hash and algorithm match the output.
- [ ] Decode base64, hex, ROT13, rail fence, or XOR with an approved local CyberChef copy if available. Verify: the output matches the question and the decoding steps reproduce it.
- [ ] Look up the SID with `Get-LocalUser -Name "<name>"` or `Get-ADUser -Identity "<name>"`. Verify: the SID belongs to the exact account. Use `wmic useraccount get name,sid` only if WMIC is installed.
- [ ] [DC] Inspect retained deleted AD objects with `Get-ADObject -Filter 'isDeleted -eq $true' -IncludeDeletedObjects -Properties objectSid,msDS-LastKnownRDN`.
  Verify: the deleted object's recorded name and SID match the question where retained.
- [ ] Inspect shares with `Get-SmbShare` and `Get-SmbShareAccess -Name "<share>"`. Verify: the share name, path, and share grants. Check NTFS separately with `Get-Acl -LiteralPath "<path>" | Format-List`.

## 10. Final check

- [ ] **[PAUSE] Get explicit approval and confirm recovery access before restarting.** Verify: the allowed restart window and pending changes are recorded.

- [ ] Retest each required service, app, and login from an authorized client. Verify: every required workflow passes, including after an approved restart.
- [ ] Refresh the score report. Verify: the score and penalty list against the baseline and last change.
- [ ] Undo the latest change if points dropped or required functionality broke. Verify: the restored setting, workflow, and refreshed score.
- [ ] Re-read the README line by line. Verify: each request is complete and no forbidden setting or functionality changed.
- [ ] Compare scored items with the category sheet if provided. Verify: remaining categories or items are noted.
- [ ] Reopen each Forensics Question. Verify: every saved response follows the exact requested format, including `ANSWER:` where supplied.

### Penalties to avoid

- Disabling or stopping a required service.
- Removing a required user or app, or demoting a required admin.
- Breaking a workflow the README requires.
- Losing your login or the last working admin.
- Deleting an unauthorized account instead of disabling it.
