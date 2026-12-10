# CyberPatriot Windows Guide: what to know, how to use the script, and what the script cannot do

For Windows 11 and Windows Server 2022. This guide covers the *knowledge* around
the script. The two checklists have the step-by-step tick boxes:
`CyberPatriot Windows checklist.md` (scripts + manual) and
`CyberPatriot Windows manual checklist.md` (no scripts).

Rule zero: **the script is a fast first pass, not the whole competition.**
It handles settings that are the same on every image. Users, software, files,
malware, forensics and the README's service requirements need *you*.

---

## Part 1. What to know before touching any image

### 1.1 The scoring model
- Points come from a hidden list of vulnerabilities, grouped in categories
  (Account Policy, Application Security Settings, Application Updates,
  Defensive Countermeasures, Forensics Questions, Local Policy, Operating System
  Updates, Malware, Prohibited Files, Unwanted Software, Service Auditing,
  Uncategorized OS Settings, User Auditing). The category sheet for the round tells you how many
  items each category has; use it to know when a category is "done".
- You are also *penalized*: disabling a required service, removing required
  software or users, breaking the README's stated functionality.
- Past answer keys (see `feed/`, not committed) show the pattern: User Auditing is the
  biggest category; Windows images typically also score firewall on, a
  password/lockout setting, an audit setting, a service stopped, SMB1 off,
  RDP NLA, one or two app updates, and a few prohibited files/software.

### 1.2 Read the README first, in this order
1. Who is **you** (the primary account; never lock yourself out).
2. **Authorized administrators** and **authorized users** (anything else is unauthorized).
3. **Requests**: users to create, groups to fill, "must change password",
   shares to build, settings the owner asked for.
4. **Required services/apps** ("critical services", "Apache must stay up").
5. Anything **forbidden**: "do not update", "do not change X".
6. Forensic questions: read them now, answer them *before* deleting anything.

The script reads the README for **users only** (admins, users, "you"). Everything
else the README says goes into `cnf\scenario.psd1` **by you, by hand** (see Part 2).

### 1.3 Know the machine before you change it
- Is it a **member server, a domain controller, or a workstation**? (`systeminfo`,
  `Get-ADDomain`). DCs have extra checks and GPO-based policy.
- What roles/services are installed? `Get-WindowsFeature` (server),
  `Get-Service | ? Status -eq Running`, listening ports
  `Get-NetTCPConnection -State Listen`.
- Is there a scoring engine you must not break? (`CSSClient`, Aeacus, a
  "Scoring Engine" service.) The script always protects `CSSClient`.
- Are you on RDP right now? Do not deny RDP or reset your own password blindly.

### 1.4 The knowledge each category needs
You do not need all of Windows. For each category, know three things per
setting: **where it lives** (GUI path, registry key, PowerShell), **what value is
secure**, and **how it is worded in the score report**.

| Category | Must know |
|---|---|
| User Auditing | `lusrmgr.msc`, `Get-LocalUser`, `Get-LocalGroupMember Administrators`, hidden `$` accounts, "must change password", Guest/Administrator accounts, RDP group |
| Account Policy | min length/age, history, complexity, lockout threshold/duration/window, reversible encryption (`secpol.msc`, `net accounts`) |
| Local Policy | audit subcategories (`auditpol`), user rights (`secedit /export`), security options (CAD, blank passwords, anonymous SAM, SMB signing, NTLM) |
| Defensive Countermeasures | firewall profiles, Defender real-time/cloud/PUA, SmartScreen, UAC |
| Service Auditing | which services are risky (Telnet, FTP, SNMP, RemoteRegistry, SSDP, Spooler on non-print), service accounts, `sc qc`, `sc sdshow` |
| Uncategorized OS | RDP/NLA, Remote Assistance, autoplay, screen lock, file sharing, SMB1, shares, NTFS permissions |
| Application Security | per-service hardening (Part 4): IIS, FTP, SQL, Apache, MailEnable, SSH |
| Updates | Windows Update settings; per-app versions (Chrome, Firefox, 7-Zip, Notepad++, LibreOffice) |
| Unwanted software / Malware / Prohibited files | Part 5 and Part 6 |
| Forensics | Part 7 |

### 1.5 Registry map worth memorizing
Learn these locations; most scored settings are one of them:

- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` (anonymous SAM, NoLMHash, LM level, restrict anonymous, SecurityProviders)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` (UAC, CAD, legal notice)
- `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` (SMB signing, shares)
- `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` and `...\WinStations\RDP-Tcp` (RDP, NLA, security layer)
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` (Shell, Userinit, auto-logon password)
- `HKLM\...\CurrentVersion\Run`, `RunOnce`, and `HKCU` copies; `Image File Execution Options`; `AppInit_DLLs`
- `HKLM\SYSTEM\CurrentControlSet\Services\<name>` (ImagePath, Start, ObjectName: services and drivers)
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\...` (Group Policy settings; **policy overrides** hand-set values)
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` (and exclusions)
- `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL` (TLS/SSL protocols)

**Learn by diffing:** `reg export HKLM\... before.reg`, change the setting in the GUI,
export again, compare. That shows exactly which key controls which scored item.
`gpresult /h gp.html` shows which GPO overrides your change.

---

## Part 2. Using the script

### 2.1 Before the first run (2 minutes)
1. Open PowerShell **as Administrator**. Copy `windows\` to the machine.
2. `Set-ExecutionPolicy Bypass -Scope Process -Force`
3. **Fill in `cnf\scenario.psd1`** from the README:
   - `CriticalServices`: the service *names* the README needs running
     (`Get-Service | sort DisplayName | ft Name, DisplayName`). These are never stopped.
     Can't remember a name? Search by a README word, e.g.
     `Get-Service | ? { $_.DisplayName -match 'web|ftp|share|remote' } | ft Name, DisplayName, Status`.
     The same lookup table (README wording -> service name) is in the comments of `cnf\scenario.psd1`:
     IIS = `W3SVC`,`WAS`,`AppHostSvc` (+`WMSVC` if remote IIS management, `FTPSVC` for FTP); SMB file share = `LanmanServer`; RDP = `TermService`; FTP = `FTPSVC`; DNS = `DNS`;
     DHCP = `DHCPServer`; AD = `NTDS`.
   - `RdpRequired = $true` only if RDP must stay available; then list
     `RdpAllowedUsers`.
   - `NoUpdates = $true` only if the README says not to update.
   - `DefaultPassword`: the new password for accounts that need a reset (leave blank to be prompted).
   - The README is **not** read for services/RDP/updates. If you skip this file, those protections are off and you
     must say "n" at each prompt that touches something the README needs.
   **Service picker (no names to remember):** when you start `main.ps1` interactively it lists the roles it finds
   on the machine (IIS, SMB file share, RDP, FTP, DNS, DHCP, AD, SQL, Apache, MySQL, SSH, WinRM, print...) and asks
   which ones the README says are required. Type the numbers, `all` or `none`. The script then protects those
   services **and everything they depend on** for that run (it never disables them), keeps their firewall access,
   and sets RDP as required if you pick RDP. At the end it prints a "still to do by hand" checklist for each role
   you picked. After the list it also asks for any **other** required service: type part of a name or
   display name, pick from the matches, repeat, blank to finish. That covers anything the catalog lacks.
   you picked. `scenario.psd1` is not rewritten, and `-Unattended` skips the picker, so list `CriticalServices`
   there for headless runs.
4. Make sure the README is visible on a Desktop (`.txt/.rtf/.docx/.html/.url/.lnk`)
   or in `C:\CyberPatriot\` / `C:\aeacus\assets\` so the user roster can be read.

### 2.2 Run it
```powershell
.\main.ps1 -WhatIf          # preview: changes nothing, still writes the log and reports
.\main.ps1                  # menu: type numbers, names, or 'all'
.\main.ps1 -Category LocalPolicy,Services     # run specific categories
.\main.ps1 -Category all -Unattended          # headless: answers NO to every prompt
```
- Recommended order for a real round: `-WhatIf` once to read what it plans →
  run `all` interactively and **read every prompt** → open the report.
- Categories (use the script names): Accounts, ActiveDirectory, AdminTemplates, Applications,
  SystemAudit, AuditPolicy, CisBaseline, UserAudit, Defender, Features, Firewall, LocalPolicy,
  ServiceConfig, Services, UpdatesCleanup. `CisBaseline` reads `cnf\cis-items.psd1`
  (extra registry settings from the CIS Windows 11 / Server 2022 benchmarks): one prompt per
  area for the low-risk ones, one prompt each (with the downside) for the rest; decline = no change. `SystemAudit` is read-only and safe to run first.

### 2.3 What it does by itself, what it asks, what it never does
- **By itself (safe, same on every image):** password/lockout baseline, audit
  policy, security options, firewall on with required access preserved, Defender
  policy, UAC and exploit protection, SMB1 and similar legacy features, autoplay
  and Remote Assistance policy.
- **Asks first (y/n), read each one:** disabling accounts or removing admin
  rights not in the roster; password resets; stopping role services (web, FTP,
  SNMP, Telnet, Remote Registry...); denying RDP; service-permission and
  service-config fixes (IIS, FTP, SMB, SSH, DNS, DHCP...); unsharing
  non-default SMB shares; AD fixes; NTLM restrictions; checking for Windows updates.
  Say **n** when the README needs the thing.
- **Never, by design:** deleting or uninstalling anything, deleting users
  (it disables), touching the primary account, the last administrator,
  the scoring service, `krbtgt`, or machine accounts; updating third-party apps.
- Prompts in `-Unattended` mode are all **No**, so unattended runs are for testing
  not for scoring.
- Every change is backed up under `state\<run>\` with rollback data. The run
  log is `state\<run>\execution.log`.

### 2.4 After the script
1. Open `Hardening Review.html` on the Desktop. Work **red rows first**, then yellow.
2. Read `state\<run>\SystemAudit\findings.txt` and sort
   `suspicious-items.csv` by date: planted items cluster near the image build time.
3. Check required services are still running and the scoring report.
4. If the score *dropped*, undo your latest change first.
5. Re-run `SystemAudit` after you fix things; compare to the first run.

### 2.5 What SystemAudit looks for (all read-only)
Users/admin membership, hidden accounts, shares, listening ports, services with
odd paths or names, scheduled tasks (including hidden ones with no security
descriptor), startup entries, WMI subscriptions, port proxies, hosts file,
root certificates, drivers (unsigned or signed by non-Microsoft roots),
masquerading binaries (system-looking names in the wrong place), COM and
accessibility hijacks, extension DLLs, browser extensions, PowerShell modules,
RDP shadowing, BITS jobs, proxy / PAC settings, Winsock and netsh helper DLLs,
PowerShell history with notable commands, web shells in web roots, planted OS
files, orphan program folders, music/archive/credential-like files.
Findings are *leads*: confirm each one before acting.

---

## Part 3. After the script: the work that is yours

The score is usually won in this order of effort after the first pass:
1. **User Auditing:** make sure the roster matches the README exactly: unauthorized users
   disabled/removed, non-admins demoted, requested users created, requested groups
   filled, password set on every account, "must change password" only if asked,
   hidden `$` accounts, Guest off, built-in Administrator renamed/disabled per README.
2. **Unwanted software** (Part 5), **prohibited files** (Part 5), **malware** (Part 6).
3. **Service/application settings** (Part 4).
4. **App updates** by hand (Chrome, Firefox, 7-Zip, Notepad++, LibreOffice, FileZilla...)
   using the app's own updater (the script never updates third-party apps).
5. **Forensics** (Part 7).
6. README requests the script cannot know: create shares/groups (`New-LocalGroup`,
   `New-SmbShare -Name Exec -Path C:\Exec -FullAccess 'Exec SMB Users'`, then fix NTFS with `icacls`),
   hidden-share removal (`Remove-SmbShare`), "Audit File Share" check
   (`auditpol /get /subcategory:"File Share"`).

---

## Part 4. Service and role hardening (server images)

The script gives **general** service hardening and reports the rest. Use these as
the manual follow-up; each item must not break what the README requires.

### 4.0 What the script covers per service, and what is still yours

"Fix" means the script offers it behind a y/n prompt (it never fixes silently). "Report" means it only
writes the finding to `service-review.csv` and the HTML report. "Yours" is everything left after the run.

| Service / role | Script fixes (ask-first) | Script reports only | Yours afterward |
|---|---|---|---|
| **IIS web** | Directory browsing off (per site), detailed errors local-only, remove `X-Powered-By` and `Server` headers, HTTP logging on | Anonymous auth, WebDAV module | Verify directory browsing in a browser; app pool identities; HTTPS binding and TLS versions; request filtering; default/extra sites; web shells (audit lists them); site folder permissions |
| **IIS FTP** | Anonymous logon off | SSL policy | Home directory permissions, user isolation, authorization rules |
| **SMB file share** | SMBv1 off, signing required, encrypt data, reject unencrypted, minimum dialect 3.1.1 (own prompt), Everyone/Guest write to Read, **each** non-default share unshared (own prompt) | The share list | **NTFS ACL on the shared folder** (`icacls`), create shares/groups the README asks for, hidden-share and `File Share` audit checks, test access from another account |
| **RDP** | NLA, TLS layer, high encryption, Restricted Admin; add `RdpAllowedUsers` to Remote Desktop Users; deny RDP (asks) | Remote Desktop Users members | Remove unauthorized group members, test a real connection, check session timeouts and the RDP firewall scope |
| **DNS** | Dynamic updates, zone transfers, recursion (own prompt), plugin DLL, version query, scavenging | Zone list | Review zones and records for rogue entries, forwarders |
| **DHCP** | Name protection, audit logging, conflict detection | Authorization, scopes | Check scopes and options for rogue settings |
| **Active Directory** (DC only) | One prompt per item: Kerberos pre-auth, reversible encryption, delegation on admin accounts, machine account quota, anonymous LDAP, Pre-Windows 2000 group | Group membership, replication (DCSync) rights, object permissions, LDAP signing, Recycle Bin, `krbtgt` | Privileged groups, SPN accounts, GPO edit rights, LDAP signing, PingCastle or Purple Knight |
| **OpenSSH** | `sshd_config` hardening (validated with `sshd -t`, rolled back if rejected) | PasswordAuthentication, Port, AllowUsers | Authorized keys, who may log in |
| **MySQL, Apache, PHP** | Config fixes behind a prompt | Remaining settings | Default pages/accounts, remote access, extra vhosts |
| **FileZilla, Chrome, Firefox** | Firefox policy (ask-first) | Server and browser settings | Everything else, by hand |
| **SQL Server, WinRM, MailEnable, Print Spooler** | WinRM and Spooler are only offered for disabling (ask-first, skipped if required); no configuration fixes | Service state only | Entirely manual (see the sections below); the picker still protects the service and its dependencies |
| **Any role** | Restart-on-failure recovery for critical services | Service permissions (ACL) findings | Confirm the service is running and reachable at the end |

Not covered anywhere in the script: NTFS permissions on shared or web folders, TLS/SCHANNEL protocol
versions, IIS app pool identities, installing or configuring a role, and anything the README asks you to create.

### 4.0.1 Per-image after-the-script runbook
Do these after `Hardening Review.html` is clear of red rows. They are the work the script never does.

**Windows 11 workstation (RDP required)**
1. Users: roster matches the README, passwords set, no unauthorized admins (Part 3).
2. Remote Desktop Users contains only the README's accounts; test an RDP login if you can.
3. Unwanted software and media/hacking-tool files (Part 5); update the named apps by hand.
4. Malware pass: `findings.txt`, then Autoruns, then Part 6.
5. Forensics questions (Part 7), then the scoring report.

**Windows Server 2022 with IIS and SMB (this round's style)**
1. Users and roster as above.
2. IIS: browse the site and confirm no directory listing; check bindings, app pool identity, default site, web shells.
3. SMB: `Get-SmbShare`, then `icacls <path>` on the shared folder: only the groups the README allows may write; everyone else Read. Keep the README's share, and answer `n` when the script offers to unshare it.
4. Named software (Chrome, Notepad++, WinSCP, 7-Zip) updated by hand; hacking tools and media removed.
5. Confirm IIS and file sharing still work from another account, then the scoring report.

**Domain controller**
1. Run the script with AD fixes **one prompt at a time**; read each AD prompt.
2. Privileged groups, risky accounts (pre-auth, SPNs, delegation), GPO review, DNS zone settings.
3. PingCastle or Purple Knight from portable media if the rules allow it.
4. Never touch `krbtgt` or machine accounts; verify logons and replication still work.

### Active Directory / domain controller
- Policy is set by **GPO** on a DC (Default Domain Policy, Default Domain
  Controllers Policy), not only local policy. `gpresult /h`, `gpmc.msc`.
- Check privileged groups: Domain Admins, Enterprise Admins, Schema Admins,
  Administrators, Account Operators, Backup Operators, Server Operators,
  DnsAdmins, Group Policy Creator Owners.
  `Get-ADGroupMember 'Domain Admins' -Recursive`.
- Hunt risky accounts: password never expires, no Kerberos pre-auth
  (`DoesNotRequirePreAuth`), user accounts with SPNs, reversible encryption,
  `AdminCount=1` leftovers, unconstrained delegation, stale/disabled accounts.
- Require LDAP signing, SMB signing, no anonymous NSPI; check DNS zone transfers
  and dynamic updates; review GPO edit rights.
- **Never reset `krbtgt`** or touch machine accounts unless an item says so.
- Tools: ADUC, `gpmc.msc`, `dsa.msc`, PowerShell `ActiveDirectory`, **PingCastle** or
  Purple Knight for a ranked list of AD weaknesses (portable, run from media; check the
  round rules for tools and removable media, and do not install tools on the scored image).

### IIS (web)
- Directory browsing off; remove default site/`iisstart.htm` if unused.
- Authentication: anonymous only where required; app pools run as unique,
  non-admin identities; no `Everyone`/`Users` write on web roots.
- Request filtering (double escaping, hidden segments, extension deny list),
  remove `X-Powered-By` / `Server` headers, custom errors on, logging on.
- Disable WebDAV, unneeded modules, handlers, CGI/ISAPI extensions.
- TLS: disable SSL 3/TLS 1.0/1.1 (SCHANNEL keys or IIS Crypto), valid cert.
- Look for **web shells**: `.aspx/.asp/.php` in web roots modified near the
  image date, with `eval`, `Process.Start`, `cmd.exe`, `System.Diagnostics`.
- `appcmd` / `Get-WebConfiguration` / `inetmgr` for review.

### IIS FTP / FileZilla
Anonymous off, SSL required, user isolation, FTP root not writable by `Everyone`,
no weak accounts. Stop/disable FTP *only if the README does not need it*.

### SMB / file sharing
SMB1 off, signing required, guest access off, `Get-SmbShare` + `Get-SmbShareAccess`:
remove non-required shares (and hidden `Name$` ones), no `Everyone` Full/Change,
NTFS permissions match the share's intended group.

### RDP
NLA on (`UserAuthentication=1`), high encryption, Remote Desktop Users contains
only the users the README names, firewall rule scoped.

### SQL Server / MySQL
`sa` disabled/strong password, no blank/anonymous accounts, `xp_cmdshell` off,
remote access restricted, `bind-address`/network protocols as required.

### Apache / Nginx / PHP
`ServerTokens Prod`, `TraceEnable Off`, no directory listing, no default pages,
`expose_php Off`, `allow_url_include Off`, dangerous PHP functions disabled.
If the service keeps going down, something is killing it (see Part 6).

### OpenSSH / WinRM
Root/administrator login off, protocol 2, no empty passwords, MaxAuthTries,
WinRM only if required, HTTPS and allowed hosts only.

### DNS / DHCP
DNS recursion off for external, no zone transfers to any, dynamic updates secure;
DHCP name protection, audit logging on, unneeded scopes removed.

### MailEnable / other third-party servers
Review service account, relay settings (no open relay), authentication required,
default/test mailboxes, admin console exposure, logging.

---

### 4.1 Lessons from the CyberPatriot 19 Round 2 answer key (Server 2022 and Windows 11)
Both practice runs scored 89 and 90 of 100. The misses were all things the script reports or asks about; none were settings it
could not reach. What to do differently:

| Missed item | Why it was missed | Do this next time |
|---|---|---|
| "Everyone may not access this computer from the network" (Server) | An ask-first user-rights prompt was declined | Answer **y** to "Replace Everyone with Authenticated Users": real accounts still connect, only guest/anonymous stops. The README's "available to everyone" means employees |
| "Removed HFS (HTTP File Server)" (Server) | The scheduled task was disabled, but the program was left in place | **Disabling is not removing.** For "Removed X" items, uninstall it or delete its folder (stop the process and delete the task first, or it comes back). HFS was portable (`C:\HFS`), so it has no uninstall entry; the software review now flags known tool folders like it |
| "Removed SharpHound archive" (Server) | A prohibited archive was not deleted | The audit rates hacking-tool names High; delete the file and check every user folder and the Recycle Bin |
| "Removed Minesweeper" (Windows 11) | Store (UWP) games have no uninstall entry, so the software review never listed them | The software review now lists Store games. Remove with `Get-AppxPackage -AllUsers *Minesweeper* \| Remove-AppxPackage -AllUsers` |
| "Removed prohibited MP3 files" (Windows 11) | Some copies stayed behind | Find every one: `Get-ChildItem C:\ -Recurse -Include *.mp3 -Force -ErrorAction SilentlyContinue`. Check every profile, Public, other drives and the Recycle Bin. One surviving copy keeps the item unscored |

**Why points were missed (not bugs):** every miss is a deliberate report-only or ask-first rule. The scorer wants "removed", the script only reports. Plan the last 20 minutes of any round for the report's High rows: delete/uninstall prohibited software and files by hand (after forensics), and answer **y** to ask-first prompts the README does not forbid.

The Server 2022 key also lists: FTP service disabled (Debian), Guest disabled and a hidden `Backup$` share removed, Defender
exclusions for `.exe` removed, "Digitally sign communications (always)" on, an ASPX web shell in
`inetpub\wwwroot\workorders\uploads`, a plain text password file, and `Hashcat`, `TeamViewer` and `Space Cadet Pinball` removed.
The Windows 11 key lists RDP NLA, Remote Assistance off, Ctrl+Alt+Del not required, firewall on, a netcat backdoor, and
`Angry IP Scanner`, `AnyDesk` and `Minesweeper` removed.

---

## Part 5. Unwanted software and prohibited files (report-only in the script)

**Software:** list from `appwiz.cpl`, Settings → Apps, `C:\Program Files*`,
`%LOCALAPPDATA%\Programs`, Store apps, and tool folders copied in without an uninstaller.
Typical prohibited: Wireshark (unless required), Nmap/Zenmap, Npcap, John/Hashcat/Ophcrack,
Cain, Burp, Metasploit, netcat/Tini backdoors, TightVNC/TeamViewer/AnyDesk,
CCleaner, BitTorrent/aMule, games (TicTacToe, Zangband), Cursor/AI helpers if not in README.
Remove with the program's uninstaller; keep what the README requires.

**Files:** `Get-ChildItem C:\Users -Recurse -Include *.mp3,*.mp4,*.wav,*.avi,*.flac,*.zip,*.7z,*.rar`;
plain-text password files (`*password*`, `*credential*`, `*.kdbx`), tool archives, `.bat/.ps1/.vbs`
in user folders. Show hidden files and extensions in Explorer. **Answer forensics first**,
then delete. The script lists candidates in `suspicious-items.csv`; it never deletes.

---

## Part 6. Backdoors and malware: detect, contain, verify

### 6.1 Where backdoors hide (check every one)
| Place | How to look |
|---|---|
| Local accounts | hidden `$` users, new admins, `Get-LocalUser`, RID, last logon |
| Services | `Get-ServiceInventory` / SystemAudit; ImagePath in user folders, service names imitating Microsoft |
| Drivers | `drivers` with unsigned/odd signer (`sigcheck`), `.sys` outside `System32\drivers` |
| Scheduled tasks | `Get-ScheduledTask`, tasks in `\Microsoft\...` folders with scripts/user paths, tasks without a security descriptor |
| Run keys / Startup | HKLM+HKCU `Run*`, Startup folders, Winlogon `Shell`/`Userinit` |
| IFEO / accessibility | `sethc.exe`, `utilman.exe`, Image File Execution Options `Debugger` |
| WMI | `root\subscription` filters/consumers/bindings |
| DLL hijacks | `AppInit_DLLs`, COM registrations, extension DLLs, netsh helpers, Winsock LSPs, SecurityProviders |
| Network | `hosts`, proxy/PAC, port proxies (`netsh interface portproxy show all`), firewall allow rules, unknown listeners |
| Defender | exclusions (`Get-MpPreference`), tamper settings, disabled real-time |
| Persistence of access | RDP shadowing, authorized_keys / OpenSSH keys, rogue root certificates, BITS jobs |
| Web | web shells in IIS/Apache/FTP roots |
| Browsers | extensions, policies |
| Disguised binaries | `svchost.exe`, `MicrosoftEdgeUpdate.exe` etc. outside their real folder or unsigned |

### 6.2 Procedure for a suspected item
1. **Record evidence first**: path, hash (`Get-FileHash`), owner, created/modified, signer
   (`Get-AuthenticodeSignature`/`sigcheck`), who references it (task/service/Run key).
   A forensic question may ask for it.
2. **Decide**: unsigned, in a user/temp/ProgramData path, named like a system file,
   recent date, odd command line (`-enc`, `iex`, downloads) → likely hostile.
   A Microsoft-signed file in its normal place is almost never the problem.
3. **Contain**: stop the process (Process Explorer/System Informer shows parent and
   network), disable the **persistence** that restarts it (task, service, Run key,
   WMI binding) *then* delete the file. Deleting the file first leaves the trigger.
4. **Look for what it changed**: other accounts, firewall rules, Defender exclusions,
   disabled services (e.g. a "Microsoft Edge Update" binary that kept disabling Apache),
   hosts file, new certs, changed ACLs.
5. **Verify**: rerun `SystemAudit` and diff; `sfc /scannow` and
   `DISM /Online /Cleanup-Image /RestoreHealth` if system files were touched;
   Defender full/offline scan; Autoruns clean; required services up; `netstat -ano` clean.
6. **Timeline**: sort files by modified date; Event Viewer Security 4688 (process),
   4698 (task), 4720/4732 (account/group), System 7045 (service install);
   Application `MsiInstaller` for installs.

### 6.3 Tools to keep on portable media (check round rules)
Sysinternals (Autoruns, Process Explorer, TCPView, Sigcheck, AccessChk, Strings),
Everything (file search), CyberChef (decoding), HashMyFiles/`Get-FileHash`,
NirSoft RegistryChangesView, Microsoft Security Compliance Toolkit (baselines,
LGPO, Policy Analyzer), HardeningKitty (baseline audit), PingCastle (AD).
**Do not install tools on the scored image** if they could count as prohibited
software; run from media or remove afterward.

### 6.4 Things that look like malware but are not
Microsoft-signed files in `System32`/`Program Files`, Defender/Edge updater folders,
WindowsApps packages, the scoring client, VMware tools. Check the signer before acting.

---

## Part 7. Forensics questions
- Read them first; they often point at a user, file, or log.
- Event Viewer filters (4720 created, 4726 deleted, 4732 added to group, 4624/4625 logon).
- Hidden data: file descriptions, alternate data streams (`Get-Item f -Stream *`),
  hidden folders, deep paths (`robocopy dir NUL /L /S`).
- PowerShell history (`ConsoleHost_history.txt`); SystemAudit now reports notable lines.
- Hashes (`Get-FileHash -Algorithm MD5/SHA1/SHA256`), encodings (base64/hex/ROT13 in CyberChef).
- SIDs (`wmic useraccount get name,sid` / `Get-LocalUser`), Recycle Bin, browser history.
- Save every answer in the exact format asked; do not delete evidence before answering.

---

## Part 8. What is *outside* the script and codebase
Be explicit about these so nothing is assumed done:
- Uninstalling software, deleting files/malware, deleting users (script reports/disables only).
- Third-party app updates.
- README-specific work: creating users/groups/shares, group membership, "must
  change password", required settings in third-party services.
- Role-specific hardening not implemented as a safe generic fix (IIS site config
  beyond the checks, SQL/MySQL server settings, MailEnable, custom apps).
- Deep AD review (delegation, ACLs, GPO content), which the script only partly audits.
- Forensics answers.
- Anything requiring a reboot, or vendor installers.
- Tools (PingCastle, Autoruns, etc.), which are manual.

---

## Part 9. Learning plan before the competition
1. For each practice image: run the manual checklist **first** for 30 minutes, note the
   score, then run the script and compare. The gap is your study list.
2. Keep a one-page note per category: setting → where → secure value → scored wording.
3. Rotate Windows 11, member Server 2022, a domain controller, and an IIS/FTP image.
4. Drill the registry map in 1.5 using the diff technique.
5. Time-box: fixed minutes per category, then move on; review what you missed after.
6. Always read the script's prompt text, so you can explain every change it makes.

---

## Part 10. How to remove things (registry, persistence, files, malware)

Do these by hand after you have recorded the evidence (Part 6.2). **Back up first**,
use `reg export` before any registry delete, and remove the *trigger* before the file.

### 10.1 Registry basics
```powershell
reg export "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" C:\run-backup.reg   # backup
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"              # list values
Remove-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name BadValue
reg add "HKLM\...\Key" /v Name /t REG_DWORD /d 1 /f                                    # set a value
reg import C:\run-backup.reg                                                            # undo
```
- Per-user settings live in `HKCU` for *your* user and `HKU\<SID>` for others
  (`reg load HKU\tmp C:\Users\<user>\NTUSER.DAT` to edit an offline user, then `reg unload HKU\tmp`).
- GUI: `regedit` (Ctrl+F to search, File → Export to back up).
- If a setting "comes back", a GPO or script is rewriting it: `gpresult /h gp.html`,
  check Task Scheduler, Run keys and services.

### 10.2 Removing each persistence type
| Found | Remove with |
|---|---|
| Process running | `Stop-Process -Id <pid> -Force` or Task Manager → End task (find the file: right-click → Open file location) |
| Scheduled task | `Get-ScheduledTask -TaskName X \| Unregister-ScheduledTask -Confirm:$false` |
| Service | `sc stop X`, `sc config X start= disabled` (disable first), then if it is clearly malware `sc delete X` |
| Run / RunOnce value | `Remove-ItemProperty` (above); Startup folder: delete the shortcut/file (`shell:startup`, `shell:common startup`) |
| WMI subscription | `Get-CimInstance -Namespace root/subscription -ClassName __EventFilter \| Remove-CimInstance` (same for `CommandLineEventConsumer`, `__FilterToConsumerBinding`) |
| IFEO debugger | delete the `Debugger` value under `...\Image File Execution Options\<exe>` |
| Accessibility swap (sethc/utilman) | `sfc /scannow` or copy a clean file back; confirm it is Microsoft-signed |
| Winlogon Shell/Userinit | restore `explorer.exe` and `C:\Windows\system32\userinit.exe,` |
| AppInit_DLLs | clear the value and set `LoadAppInit_DLLs` to 0 |
| Hosts file | edit `C:\Windows\System32\drivers\etc\hosts` as admin, remove bad lines |
| Proxy / PAC | Settings → Network → Proxy off, or delete `ProxyServer`/`AutoConfigURL` values |
| Port proxy | `netsh interface portproxy reset` |
| Defender exclusion | `Remove-MpPreference -ExclusionPath "C:\bad"` (and `-ExclusionProcess`, `-ExclusionExtension`) |
| Rogue certificate | `certlm.msc` → find it → Delete (note the thumbprint first) |
| Bad driver | `sc stop X`, `sc config X start= disabled`; remove the `.sys` after reboot only if allowed |
| BITS job | `Get-BitsTransfer -AllUsers \| Remove-BitsTransfer` |
| Firewall rule | `Remove-NetFirewallRule -DisplayName "..."` |
| Unauthorized user | `Disable-LocalUser X` first (safe); `Remove-LocalUser X` only if the item says remove |
| Share | `Remove-SmbShare -Name X -Force` (files stay) |
| Browser extension | remove in the browser (chrome://extensions, edge://extensions, about:addons) |

### 10.3 Deleting a file that will not delete
1. Stop what uses it: `Get-Process | ? Path -like '*name*' \| Stop-Process -Force`; check services/tasks that start it.
2. Take ownership and permission: `takeown /f "C:\Windows\System32\bad.exe"` then
   `icacls "C:\Windows\System32\bad.exe" /grant Administrators:F`.
3. Delete: `Remove-Item -LiteralPath "C:\Windows\System32\bad.exe" -Force`.
4. Still locked: stop the service holding it, or schedule removal for next boot only if
   a restart is allowed. Do not delete files *inside* `WinSxS` or other system stores.
5. Check there is no second copy: `Get-ChildItem C:\ -Recurse -Filter bad.exe -Force -EA 0`.
6. Check the file does not come back (a task/service/Run key recreates or relaunches it).

### 10.4 "I deleted it but got no points" checklist
CyberPatriot scoring does not see what you did; it only checks the **end state** on a
timer (the report updates every minute or two). For "Removed X" items it generally
checks that the named file/program/user is gone, and some items also need the process or
its trigger gone. Common reasons for no points:
1. The report has not refreshed yet; wait two minutes and reload it.
2. You removed a different copy; another file with the same name is still on disk.
3. The process was still running or was restarted by a task, service or Run key, which
   also recreated the file. Remove the trigger, then the file.
4. You deleted a *user's profile/files* but not the *account* (or vice versa), or
   disabled where the item says remove (or removed where it says disable).
5. The item is path-specific (for example `C:\Windows\System32\mfc.exe` for the netcat
   backdoor); verify with `Test-Path`, `Get-Process`, and `Get-NetTCPConnection -State Listen`.
6. A later change undid it (a restore, a re-run of the script, a GPO refresh).
If it still does not score, compare with the penalty list and the category count, and move on:
time spent on one item usually costs more than it earns.
