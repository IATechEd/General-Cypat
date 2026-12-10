# CyberPatriot Windows Manual Checklist (no scripts)

Use this for a manual run with no scripts. Start at the top and work down.
The values match what the scripts would set, so the result is the same either
way. For why a setting matters or how to undo it, see the guide.

Markers:
- `[README]` depends on the scenario. Check the README before you change it.
- `[PAUSE]` can break access or destroy evidence. Finish the stated check first.
- `[DC]` applies to domain controllers only.
- The biggest scoring categories come first, so if time is short, work in order.
- Shortcuts: `Win+R` opens Run. Open **PowerShell as Administrator**
  (right-click Start → Terminal (Admin) / Windows PowerShell (Admin)).

---

## 0. First 10 minutes: read before you change anything

- [ ] Read the **whole README** (may be a Desktop shortcut to a web page/PDF). Write down:
  - [ ] authorized **administrators**, **users**, and which account is **you**
  - [ ] **critical services** and **required software**
  - [ ] tasks: create user/group, add users to a group, create a share/OU, specific settings
  - [ ] "do not update" / "do not change X" rules
- [ ] Screenshot the README and the score report.
- [ ] Open every **Forensics Question** file on the Desktop. Answer what you
      can now, before cleanup removes the evidence. Keep the `ANSWER:` format exactly.
- [ ] Check your tools open: PowerShell, cmd, regedit, Task Manager, Event
      Viewer, `services.msc`. If one is blocked, fix that first (§11).
- [ ] `[PAUSE]` Save the evidence. If the **Windows Event Log** service is
      disabled, start it (this is the only change to make now), then save the
      Security log (Event Viewer → Security → *Save All Events As…*) before
      auditing changes fill it.

---

## 1. User Auditing (biggest category: 5-7 items)

`lusrmgr.msc` (workstation) or `dsa.msc` (domain controller). Command: `net user`, `net localgroup Administrators`.

- [ ] **Disable unauthorized users** only after confirming the complete
      README roster and protecting primary, auto-login, service/task and scorer
      accounts. Keep another usable administrator. Preserve accounts for review;
      watch for look-alike names (`Administrat0r`, trailing spaces).
- [ ] **Administrators group**: only README admins. Remove everyone else (`net localgroup Administrators <user> /delete`).
- [ ] Add README admins who are missing from Administrators.
- [ ] **Create missing README users** (`net user <name> <password> /add`).
- [ ] Enable README users who are disabled.
- [ ] **Set a strong password on every other user** (not yourself unless the README says so):
      `net user <name> CyberSecure1!2026`. 14+ chars, upper/lower/digit/symbol.
- [ ] Users with "Password never expires" or no password: uncheck in user
      Properties (leave your own account alone).
- [ ] **Guest** account disabled. Built-in **Administrator** disabled
      if you're not using it [README].
- [ ] Check **other groups**: Remote Desktop Users, Backup Operators, Power
      Users, Remote Management Users, Event Log Readers, Hyper-V
      Administrators, and every **custom group**. Remove users who don't belong.
- [ ] **[README]** create requested groups, add listed users, set "must change password at next logon" only if asked.
- [ ] Read each user's **Description** field. Clues and passwords get planted there.

---

## 2. Account Policy

`secpol.msc` → Account Policies. **[DC]:** do this in `gpmc.msc` →
Default Domain Policy → Edit → Computer Config → Policies → Windows Settings →
Security Settings, then `gpupdate /force`.

**Password Policy**
- [ ] Enforce password history: **24**
- [ ] Maximum password age: **90** (scoring accepts 30-90)
- [ ] Minimum password age: **5** (accepts 1-30)
- [ ] Minimum password length: **14**
- [ ] Password must meet complexity: **Enabled**
- [ ] Store passwords using reversible encryption: **Disabled**

**Account Lockout Policy**
- [ ] Account lockout threshold: **10** (not 0)
- [ ] Account lockout duration: **30** min
- [ ] Reset account lockout counter after: **30** min

> Your own password may now be "expired" if it's older than 90 days. Set
> *Password never expires* on **your** account only, or you'll be forced to change it at next logon.

---

## 3. Local Policies (often 5-9 items on servers)

`secpol.msc` → Local Policies. **[DC]:** Default **Domain Controllers**
Policy in `gpmc.msc` instead (it overrides local settings).

### Audit Policy
- [ ] Every category **Success and Failure**. Fastest in admin PowerShell:
      `auditpol /set /category:* /success:enable /failure:enable`
- [ ] Security Options → *Audit: Force audit policy subcategory settings…*: **Enabled**

### User Rights Assignment
Remove any **individual user**, **Everyone**, **Guests** or **Anonymous** that appears where it shouldn't.
- [ ] Access Credential Manager as a trusted caller: **(empty)**
- [ ] Access this computer from the network: **Administrators, Authenticated Users** (+ Enterprise DCs [DC]). Remove **Everyone** unless README needs guest/anonymous shares
- [ ] Act as part of the operating system: **(empty)**
- [ ] Create a token object: **(empty)**
- [ ] Create permanent shared objects: **(empty)**
- [ ] Enable accounts to be trusted for delegation: **(empty)** (**Administrators** on a DC)
- [ ] Debug programs: **Administrators**
- [ ] Load and unload device drivers: **Administrators**
- [ ] Manage auditing and security log: **Administrators**
- [ ] Modify firmware environment values: **Administrators**
- [ ] Take ownership of files or other objects: **Administrators**
- [ ] Force shutdown from a remote system: **Administrators**
- [ ] Create a pagefile: **Administrators**
- [ ] Back up / Restore files and directories: **Administrators, Backup Operators**
- [ ] Add workstations to domain: **Administrators**
- [ ] Log on as a service / batch job: no unexpected **users** (keep accounts services/tasks actually run as)
- [ ] Deny access from network / Deny log on locally / as batch / as service / through RDP: include **Guests**

### Security Options
**Accounts**
- [ ] Guest account status: **Disabled**
- [ ] Limit local account use of blank passwords to console logon only: **Enabled**

**Devices**
- [ ] Allow undock without having to log on: **Disabled**
- [ ] Prevent users from installing printer drivers: **Enabled**

**Interactive logon**
- [ ] Do not require CTRL+ALT+DEL: **Disabled**
- [ ] Don't display last signed-in: **Enabled**
- [ ] Display user information when the session is locked: **Do not display user information**
- [ ] Machine inactivity limit: **900** seconds
- [ ] Machine account lockout threshold: **10**
- [ ] Prompt user to change password before expiration: **14** days

**Microsoft network client / server**
- [ ] Client: Digitally sign communications (always): **Enabled**
- [ ] Client: Send unencrypted password to third-party SMB servers: **Disabled**
- [ ] Server: Digitally sign communications (always): **Enabled**
- [ ] Server: Disconnect clients when logon hours expire: **Enabled**

**Network access**
- [ ] Allow anonymous SID/Name translation: **Disabled**
- [ ] Do not allow anonymous enumeration of SAM accounts: **Enabled**
- [ ] Do not allow anonymous enumeration of SAM accounts and shares: **Enabled**
- [ ] Do not allow storage of passwords and credentials for network authentication: **Enabled**
- [ ] Let Everyone permissions apply to anonymous users: **Disabled**
- [ ] Named Pipes / Shares that can be accessed anonymously: **(empty)**
- [ ] Restrict anonymous access to Named Pipes and Shares: **Enabled**
- [ ] Restrict clients allowed to make remote calls to SAM: **Administrators: Allow**
- [ ] Sharing and security model for local accounts: **Classic**

**Network security**
- [ ] Allow Local System to use computer identity for NTLM: **Enabled**
- [ ] Allow LocalSystem NULL session fallback: **Disabled**
- [ ] Allow PKU2U authentication requests to use online identities: **Disabled**
- [ ] Do not store LAN Manager hash value on next password change: **Enabled**
- [ ] Force logoff when logon hours expire: **Enabled**
- [ ] LAN Manager authentication level: **Send NTLMv2 response only. Refuse LM & NTLM**
- [ ] (Workstation only, if no file sharing/RDP needed) Restrict NTLM incoming/outgoing: **Deny all**. Skip on domain machines.

**Others**
- [ ] Audit: Shut down system immediately if unable to log security audits: **Disabled**
- [ ] Recovery console: both options **Disabled**
- [ ] Shutdown: Allow system to be shut down without having to log on: **Disabled**
- [ ] System cryptography: Force strong key protection: **User is prompted when the key is first used**
- [ ] System objects: Require case insensitivity: **Enabled**; Strengthen default permissions: **Enabled**

**User Account Control** (all of these)
- [ ] Admin Approval Mode for the Built-in Administrator account: **Enabled**
- [ ] Allow UIAccess applications to prompt without the secure desktop: **Disabled**
- [ ] Elevation prompt for administrators: **Prompt for consent on the secure desktop**
- [ ] Elevation prompt for standard users: **Automatically deny elevation requests**
- [ ] Detect application installations and prompt for elevation: **Enabled**
- [ ] Only elevate UIAccess applications installed in secure locations: **Enabled**
- [ ] Run all administrators in Admin Approval Mode: **Enabled**
- [ ] Switch to the secure desktop when prompting for elevation: **Enabled**
- [ ] Virtualize file and registry write failures: **Enabled**
- [ ] *(optional, last)* Only elevate executables that are signed and validated: **Enabled**. Blocks unsigned installers, so do it at the end.

> Before leaving secpol: `gpedit.msc` can hold the **same settings set
> insecurely** and wins at the next `gpupdate`. Check it in §10.

---

## 4. Defensive Countermeasures

**Firewall** (`wf.msc` or Settings → Windows Security → Firewall)
- [ ] Domain, Private and Public profiles **On**; inbound **Block**, outbound **Allow**.
      (`Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow`)
- [ ] Logging on for each profile: log dropped + successful, 16384 KB.
- [ ] **Inbound rules**: disable allow-rules for odd programs/ports (nc.exe, 4444, 1337, 31337, a program in a user folder).
      Keep rules for the README's critical services.

**Microsoft Defender** (Windows Security → Virus & threat protection)
- [ ] Real-time, cloud-delivered, automatic sample submission, tamper protection **On**.
- [ ] **Exclusions**: Manage settings → Exclusions → remove all (except the CyberPatriot folder if the README says to keep it).
- [ ] Update definitions: Protection updates → Check for updates.
- [ ] Policies that switch Defender off: `gpedit.msc` → Computer → Admin
      Templates → Windows Components → Microsoft Defender Antivirus:
      *Turn off Microsoft Defender Antivirus* = **Disabled**;
      Real-time Protection → *Turn off real-time protection* = **Disabled**.
      Set to **Disabled**, not "Not configured". Scoring looks for the value.
- [ ] Potentially unwanted app blocking **On**; SmartScreen **Warn/Block**.
- [ ] Run a **Quick scan** (full scan in the background if time allows).

**Exploit protection** (Windows Security → App & browser control → Exploit protection → System settings)
- [ ] Review **DEP**, **Bottom-up ASLR**, **SEHOP** and **CFG**. Check
      required application compatibility before changing Mandatory ASLR or
      boot-level DEP; do not change boot settings on encrypted or unverified
      drives.

---

## 5. Service Auditing

`services.msc` (sort by Startup Type). **Never disable a README critical service.**

Stop + set **Disabled** unless the README needs them:
- [ ] **World Wide Web Publishing (W3SVC)** / IIS Admin: only if no website is required
- [ ] **Microsoft FTP Service (FTPSVC)**: only if no FTP is required
- [ ] Telnet, SNMP, Simple TCP/IP Services, Remote Registry, Routing and Remote Access
- [ ] Print Spooler (if no printing needed)
- [ ] Internet Connection Sharing, SSDP Discovery, UPnP Device Host, Bluetooth Audio Gateway, Microsoft iSCSI Initiator, Remote Access Auto Connection Manager, Windows Media Player Network Sharing
- [ ] **Remote Desktop**: off unless README needs it
      (System Properties → Remote → *Don't allow remote connections*), and
      **uncheck Remote Assistance** on the same tab.

Make sure these are **Automatic + Running** (images plant them disabled):
- [ ] **Windows Update** (unless README says no updates), Windows Event Log,
      Windows Defender Firewall, Microsoft Defender Antivirus, Base Filtering
      Engine, DHCP Client, DNS Client, Security Center, Server (if sharing needed)
- [ ] Every README critical service: **Automatic**, **Running**, and it actually works.

Look for **suspicious services**: odd names, or a path in `C:\Users`,
`Temp`, `ProgramData` (Properties → Path to executable). Stop, disable,
note the exe (Malware §8).

---

## 6. Operating System Updates

Skip entirely if the README says not to update.
- [ ] Settings → Windows Update → **Check for updates**, install. Start
      early (slow); do not restart without explicit operator approval.
- [ ] `gpedit.msc` → Windows Components → Windows Update → *Configure
      Automatic Updates*: review **3 – Auto download and notify for install**
      against the scenario. Check effective domain/MDM and deadline policies.
- [ ] Remove any policy that blocks updates (*Remove access to use all Windows Update features* = Disabled).

## 7. Application Updates

- [ ] Update each **required** app the image has: browsers, Notepad++,
      7-Zip, LibreOffice, FileZilla, VLC, Wireshark (if required)… Use the
      app's own updater or the vendor's site.
- [ ] Turn on each app's automatic-update setting where it has one.

---

## 8. Unwanted Software / Malware / Prohibited Files

**Unwanted software** (`appwiz.cpl` + Settings → Apps)
- [ ] Uninstall what's prohibited **and not required by the README**:
      games, hacking tools (Wireshark, Nmap, John, Cain, Ophcrack, Hashcat),
      remote tools (TightVNC, TeamViewer, AnyDesk), P2P/torrent, CCleaner,
      unexpected AI/dev tools. The same program can be required on one image
      and prohibited on another.
- [ ] Also check `C:\Program Files*`, `C:\Users\*\AppData\Local\Programs`, Store apps.

**Malware / backdoors**
- [ ] Listening ports: `netstat -ano` (or `Get-NetTCPConnection -State Listen`) → match the PID in Task Manager → Details. Unknown listener = suspect.
- [ ] **Task Scheduler** (`taskschd.msc`): review tasks that run scripts or
      executables from user folders/Temp, including under Microsoft-named
      folders. Confirm purpose, required applications and forensic evidence
      before manually addressing a malicious task and its payload.
- [ ] **Startup**: Task Manager → Startup; `regedit` →
      `HKLM\…\CurrentVersion\Run`, `RunOnce`, same under `HKCU`; Startup
      folders (`shell:startup`, `shell:common startup`).
- [ ] `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`: `Shell` = `explorer.exe`, `Userinit` = `C:\Windows\system32\userinit.exe,`
- [ ] **Image File Execution Options** (same key path, `…\Image File Execution Options`): delete any `Debugger` value (e.g. on sethc.exe, utilman.exe).
- [ ] `…\CurrentVersion\Windows` → `AppInit_DLLs` should be empty.
- [ ] Sticky Keys / Utilman backdoor: if `C:\Windows\System32\sethc.exe` or `utilman.exe` was replaced → `sfc /scannow`.
- [ ] Known names: `nc.exe`/`ncat`, `tini.exe`, `mimikatz`, `*shell*`, `*backdoor*`, `*.ps1` in odd places, `.bat`/`.vbs` in AppData.
- [ ] Kill the process first (Task Manager), then delete the file.

**Prohibited files**
- [ ] Search all of `C:\Users` (File Explorer search, or Everything tool) for
      `*.mp3 *.mp4 *.wav *.avi *.mov *.flac`, plus `*.zip/*.7z/*.rar` of tools.
      Delete unless the README or a forensic question needs them.
- [ ] Plain-text password files/lists, PII spreadsheets → delete (after forensics).
- [ ] Show hidden files first: File Explorer → View → **Hidden items** and **File name extensions**.

---

## 9. Uncategorized OS Settings

- [ ] **Shares** (`fsmgmt.msc` or `Get-SmbShare`): remove shares the README
      doesn't need, including hidden ones ending in `$` (not ADMIN$/C$/IPC$/
      NETLOGON/SYSVOL). **[README]** create requested shares with the exact
      permissions it gives. No Everyone Full/Change.
- [ ] **SMBv1 off**: Turn Windows features on or off → uncheck *SMB 1.0/CIFS*
      (or `Set-SmbServerConfiguration -EnableSMB1Protocol $false`).
- [ ] Windows features off: **PowerShell 2.0**, **Telnet Client**, **TFTP Client**.
- [ ] RDP (if required): System Properties → Remote → *Allow connections only with **Network Level Authentication***.
- [ ] AutoPlay off: Settings → Bluetooth & devices → AutoPlay → Off.
- [ ] Screen lock: lock after 15 min of inactivity (covered by Machine inactivity limit).
- [ ] Automatic logon off: `Winlogon` key → `AutoAdminLogon` = `0`, delete `DefaultPassword` (only if you know your password).
- [ ] Windows Recovery Environment on: `reagentc /enable`.
- [ ] **Folder permissions**: right-click → Properties → Security on web
      roots, shares, program folders. Remove Everyone/Users with Write/Full.

---

## 10. Group Policy (`gpedit.msc`): settings images plant here

Computer Configuration → Administrative Templates. Set these exactly:
- [ ] System → Credentials Delegation → *Encryption Oracle Remediation*: **Enabled, Force Updated Clients**
- [ ] System → Local Security Authority → *Configure LSASS to run as protected process*: **Enabled**
- [ ] MS Security Guide (if present) → *WDigest Authentication*: **Disabled**; *SMB v1 server*: **Disabled**
- [ ] Network → DNS Client → *Turn off multicast name resolution*: **Enabled**
- [ ] Network → Lanman Workstation → *Enable insecure guest logons*: **Disabled**
- [ ] Windows Components → AutoPlay Policies → *Turn off Autoplay*: **Enabled (All drives)**; *Set the default behavior for AutoRun*: **Do not execute**
- [ ] Windows Components → Remote Desktop Services → Session Host → Security → *Require user authentication… NLA*: **Enabled**; *Set client connection encryption level*: **High**; *Always prompt for password*: **Enabled**
- [ ] System → Remote Assistance → *Configure Offer* and *Solicited Remote Assistance*: **Disabled**
- [ ] Windows Components → File Explorer → *Turn off DEP for Explorer*: **Disabled**
- [ ] Windows Components → Credential User Interface → *Do not display the password reveal button*: **Enabled**; *Enumerate administrator accounts on elevation*: **Disabled**
- [ ] System → Logon → *Do not enumerate connected users*: **Enabled**; *Turn off picture password*: **Enabled**; *Turn on convenience PIN sign-in*: **Disabled**
- [ ] System → Audit Process Creation → *Include command line in process creation events*: **Enabled**
- [ ] Windows Components → Windows Defender SmartScreen → Explorer → *Configure SmartScreen*: **Enabled, Warn and prevent bypass**
- [ ] Windows Components → Windows Installer → *Always install with elevated privileges*: **Disabled** (both Computer and User config)
- [ ] Scan both **Computer** and **User** Configuration → Administrative
      Templates → *All Settings* (sort by **State**) for anything disabling
      Task Manager, regedit, cmd, Defender, firewall, or updates.
- [ ] Then: `gpupdate /force`, and re-check the score didn't drop.

---

## 11. Blocked tools (fix first if you hit them)

`gpedit.msc` → **User** Configuration → Administrative Templates:
- [ ] System → *Prevent access to the command prompt*: **Disabled**
- [ ] System → *Prevent access to registry editing tools*: **Disabled**
- [ ] System → Ctrl+Alt+Del Options → *Remove Task Manager*: **Disabled**
- [ ] Windows Components → Windows Security → page "hide" policies: **Disabled**
- [ ] If gpedit itself is blocked: regedit `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System` (and `HKLM`), delete `DisableTaskMgr` / `DisableRegistryTools`; `HKCU\Software\Policies\Microsoft\Windows\System` → delete `DisableCMD`.
- [ ] PowerShell broken? Try `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`, or check the Execution Policy GPO (Windows Components → Windows PowerShell).

---

## 12. Application Security Settings (critical services, README)

Only for services the image actually uses. Test the service after each change.

- [ ] **IIS** (`inetmgr`): Directory Browsing **Disabled**; Error Pages → *Detailed errors for local requests only*; Logging **on**; Anonymous auth only if the site needs it; remove the `X-Powered-By` header (HTTP Response Headers).
- [ ] **IIS FTP**: FTP Authentication → *Anonymous* **Disabled**; FTP SSL Settings → *Require SSL* if a certificate exists.
- [ ] **SMB**: SMBv1 off, signing on (§3), share permissions per README. If
      SMB 3.1.1 or SMB over QUIC is required, check OS/role support, effective
      configuration and client access before and after any change.
- [ ] **RDP**: NLA on, encryption High.
- [ ] **DNS Server** (`dnsmgmt.msc`): zone Properties → Zone Transfers → *Only to listed servers* or off; Dynamic updates → **Secure only**; Server → Advanced → recursion as README needs. Check `HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters` for **ServerLevelPluginDll** (delete = backdoor).
- [ ] **OpenSSH** (`C:\ProgramData\ssh\sshd_config`): `PermitEmptyPasswords no`, `PermitRootLogin no`, `X11Forwarding no`, `PasswordAuthentication` per README → restart sshd.
- [ ] **SQL Server** (SSMS): `sa` disabled; no blank/weak logins; logins match README; `xp_cmdshell` off; mixed mode only if needed.
- [ ] **MySQL** (`my.ini`): `bind-address=127.0.0.1` (unless remote needed), `local-infile=0`, no anonymous users, root password set.
- [ ] **PHP** (`php.ini`): `expose_php = Off`, `display_errors = Off`, `allow_url_include = Off`, `allow_url_fopen = Off` (if site allows), `disable_functions` exec-type functions.
- [ ] **Apache** (`httpd.conf`): `Options -Indexes`, `ServerTokens Prod`, `ServerSignature Off`, `TraceEnable Off`.
- [ ] **FileZilla Client**: Settings → FTP over TLS → minimum **TLS 1.3**. **FileZilla Server**: no anonymous, require TLS.
- [ ] **Browsers** (Firefox/Chrome/Edge): review pop-up blocking, HTTPS-only,
      Safe Browsing and password-saving settings for each required profile and
      its exceptions. In Firefox check `about:policies` for active policies and
      errors; check automatic updates only when the scenario permits updates.
- [ ] Service recovery: Properties → Recovery → *Restart the Service* on failures (scored on some images).

---

## 13. Active Directory [DC]

`dsa.msc` → View → **Advanced Features** on. ADSI Edit = `adsiedit.msc`.
- [ ] **Domain Admins, Enterprise Admins, Schema Admins, Administrators,
      DnsAdmins, Account/Server/Backup/Print Operators, Group Policy Creator
      Owners**: only README admins (Schema/Enterprise Admins normally only Administrator).
- [ ] Each user → Properties → **Account** tab:
  - *Do not require Kerberos preauthentication* **unchecked**
  - *Store password using reversible encryption* **unchecked**
  - *Use only Kerberos DES encryption types* **unchecked**
  - Admins: *Account is sensitive and cannot be delegated* **checked**
  - *Password never expires* unchecked (except service accounts / you)
- [ ] **DCSync rights**: domain root (right-click domain → Properties →
      Security → Advanced): no normal user/group with *Replicating Directory
      Changes (All)*. Remove it.
- [ ] Groups → Properties → **Managed By**: clear on privileged groups.
- [ ] **Anonymous LDAP**: ADSI Edit → Configuration → CN=Services → CN=Windows
      NT → CN=Directory Service → Properties → `dSHeuristics`: 7th character
      must be **0** (e.g. `0000002` → `0000000`).
- [ ] **Pre-Windows 2000 Compatible Access** group: remove *Anonymous Logon* and *Everyone*.
- [ ] Domain root → Properties (ADSI Edit) → `ms-DS-MachineAccountQuota` = **0**.
- [ ] Delegation tab on users/computers (not DCs): *Do not trust for delegation*, unless the README needs it.
- [ ] `gpmc.msc`: read every **custom GPO**'s Settings tab (planted GPOs
      re-apply bad settings). Fix password/lockout in Default Domain Policy,
      rights/security options in Default Domain Controllers Policy.
- [ ] *Domain controller: LDAP server signing requirements*: **Require signing** (DDC Policy → Security Options).
- [ ] **[README]** create OUs/groups, move users.
- [ ] **Never** reset krbtgt or touch scoring/service accounts.
- [ ] Forensics: AD Recycle Bin (`Get-ADObject -Filter * -IncludeDeletedObjects`) shows deleted users and their SIDs.

---

## 14. Forensics techniques (2-5 questions, high points)

- [ ] Event Viewer → Security, *Filter Current Log* by ID: **4720** user
      created, **4726** deleted, **4732** added to group, **4781** renamed,
      **4624/4625** logon OK/failed, **4688** process created; System **7045**
      service installed; Application **MsiInstaller** = software installs.
- [ ] Hidden data: user/service **descriptions**, **alternate data
      streams** (`Get-Item <file> -Stream *`), hidden files, deep folder trees
      (`robocopy <dir> NUL /L /S` to list/count past permissions).
- [ ] PowerShell history: `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`.
- [ ] Hashes: `Get-FileHash <file> -Algorithm MD5` (or SHA1/SHA256).
- [ ] Decoding: base64, hex, ROT13, rail fence, XOR → **CyberChef**.
- [ ] Find files: **Everything** (voidtools) or `Get-ChildItem C:\ -Recurse -Filter *name* -ErrorAction SilentlyContinue`.
- [ ] SIDs: `wmic useraccount get name,sid` or `Get-ADUser <name>`.
- [ ] Shares/permissions: `Get-SmbShare`, `Get-Acl <path> | fl`.

---

## 15. Before you stop

- [ ] Check required services and the score after changes. Restart only when
      explicitly approved and safe; some updates remain pending until then.
- [ ] If points dropped after a change, undo that change first.
- [ ] Re-read the README line by line; tick every request.
- [ ] Compare scored-items count per category with what's left (category sheet).
- [ ] All forensic answers saved in the right format.

## Penalties to avoid
- Disabling/stopping a **critical service** or uninstalling **required software**.
- Deleting an **authorized user** or demoting an **authorized admin**.
- Changing your own password/locking yourself out.
- Breaking a critical service with a config change. **Test after every change.**
