# CyberPatriot Windows Checklist

Use this when scripts are allowed. Read the README and open the forensics
questions first, then preview the script, run it, and finish by hand. The
scripts do the repeatable settings. This list covers the decisions that depend
on the README and the work the scripts only report.

No scripts allowed this round? Use **`CyberPatriot Windows manual checklist.md`**:
the same hardening, step by step by hand.

Every scored item falls into one of the official CyberPatriot categories.
They're used as headings below so you can match them to the score report.

---

## 1. Before you touch anything (first 10-15 minutes)

- [ ] **Read the whole README.** It may be a Desktop shortcut that opens a
      web page or PDF. Write down:
  - authorized administrators, authorized users, and which one is **you**
  - **critical services** (web, FTP, SQL, DNS, AD, SMB, RDP, SSH…) and
    required software ("must keep X installed")
  - special requests: create user/group, add users to a group, create a
    share, set a specific setting, "do not update", "do not change X"
- [ ] **Screenshot** the README, the score report and the category counts.
- [ ] **Open every Forensics Question now**, before running anything.
      Answers often live in files, logs, accounts or malware that hardening
      changes or removes. Answer the easy ones, and note where the hard ones
      point.
- [ ] Fill in `cnf\scenario.psd1`: `CriticalServices`, `RdpRequired`
      (+ `RdpAllowedUsers`), `NoUpdates`. The scripts also read the README,
      but the file is your backup when the README is online-only.
- [ ] Check the tools you'll need work: PowerShell, cmd, regedit, Task
      Manager, Event Viewer, MMC. If one is blocked, run the
      `defender-and-malware` category first (it removes the
      DisableCMD/DisableRegistryTools/DisableTaskMgr lockdowns).

## 2. Run the scripts

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\main.ps1 -WhatIf      # preview: changes nothing
.\main.ps1              # pick categories, or 'all'; answer each y/n prompt
```

- **Automatic:** only safe, universal settings (password/lockout policy,
  audit policy, security options, firewall on, Defender policy, UAC and system
  exploit protection). Boot-level DEP requires a verified decrypted drive and
  confirmation after checking application compatibility.
- **Asks first (y/n):** anything a scenario might depend on, such as
  stopping a role service, account/roster changes, password resets,
  service-config fixes, AD fixes, RDP and NTLM. Say **n** when
  the README needs the thing.
- **Never done by the scripts:** uninstalling software, deleting files,
  deleting users the README might need, changing Domain/Enterprise/Schema
  Admins membership.
  These go in the report for you.
- When it finishes, open **`Hardening Review.html`** on the Desktop and
  work through the red rows, then the yellow ones. CSV detail is in
  `state\<run>\` (`suspicious-items.csv`, `software-review.csv`,
  `service-review.csv`, `ad-review.csv`).
- Check required functionality and the score after changes. Do not restart the
  image unless the operator explicitly decides it is safe and necessary; check
  effective policy when it refreshes.

---

## 3. Manual work by scoring category

### User Auditing (usually the biggest category: 5-7 items)
Scripts: compare users and admins with the README, and offer to
fix/create/reset. Report: groups, descriptions, missing users.
- [ ] Unauthorized users: confirm each against the README; the script
      **disables** them (ask-first), preserving their accounts. Look-alike
      names (`Administrat0r`, hidden characters) are flagged in the report.
- [ ] If account discovery reports unknown service identities or task
      principals, review them first; account changes are blocked until safety is
      verified. Do not assume a group SID identifies individual users.
- [ ] Wrong admins demoted; missing admins promoted.
- [ ] **README tasks:** create user X, create group Y, add users A,B to Y,
      put specific users in Remote Desktop Users. Scored as their own
      items. Scripts never guess these.
- [ ] Custom groups: read each member list (a user "hidden" in a group the
      README mentions is a common trick).
- [ ] Every other user has a strong password (Accounts offers the
      `DefaultPassword`). **Don't change your own** unless the README says
      to.
- [ ] Users with "password never expires" / "password not required"
      (report). "User must change password at next logon" only when the
      README asks for it.
- [ ] Guest disabled; built-in Administrator disabled/renamed only if the
      README allows it (renaming is ask-first because it needs typed names).

### Account Policy / Local Policy
Scripts apply password, lockout, audit and security options; user-rights changes are ask-first.
- [ ] Spot-check in `secpol.msc` after the run and after policy refresh.
- [ ] **Domain controller:** verify the values in `gpmc.msc` > Default Domain
      Policy (password/lockout) and Default Domain Controllers Policy (user
      rights, security options). Domain GPOs override local settings.
- [ ] Review proposed user-rights changes and role dependencies. **Everyone
      in "Access this computer from the network"** is ask-first: say y
      unless the README needs guest/anonymous share access (scored on CP-18
      Server).

### Defensive Countermeasures
Scripts: firewall on (all profiles), Defender policy, ask-first ASR rules, exclusions
removed, tamper/UI lockdowns removed.
- [ ] Windows Security opens and shows everything green; definitions update.
- [ ] Firewall: look at **inbound allow rules** for odd ports/programs
      (e.g. a rule for `nc.exe`, port 4444/1337/443 to a user folder).
      Keep the critical service's rules.
- [ ] BitLocker/encryption only if the README asks.

### Service Auditing
Scripts: disable known-unneeded services; role services (IIS, FTP, SNMP,
Telnet, RemoteRegistry, Spooler, RRAS) are **ask-first**.
- [ ] Answer each prompt against the README's critical services.
- [ ] Services you don't recognize: check the binary path (user folders,
      `Temp`, odd names). SystemAudit lists hidden and suspicious services.
- [ ] Critical services: **Running + Automatic** and still working (open the
      site, connect to the share, query DNS). A broken critical service is a
      penalty.

### Operating System Updates
- [ ] Unless the README says "do not update": Windows Update service
      Automatic (script) → **Settings > Windows Update > Check** and install.
      Start early; it's slow. The script requests notification before
      installation; schedule any restart only with explicit operator approval.

### Application Updates
Scripts never update third-party apps; do it by hand.
- [ ] Update each **required** app (Firefox/Chrome, Notepad++, 7-Zip,
      LibreOffice, FileZilla, VLC, Wireshark *if required*…). Use the app's
      own updater or the vendor installer (or `winget upgrade <id>` by hand).
- [ ] Turn on the app's own auto-update setting where it has one.

### Unwanted Software (Policy Violation)
Report only: `software-review.csv` + "Installed software" table.
- [ ] Uninstall what's prohibited **and not required by the README**:
      games (TicTacToe, Solitaire clones, Minecraft), hacking tools
      (Wireshark, Nmap, Cain, John, Ophcrack), remote tools (TightVNC,
      TeamViewer, AnyDesk), P2P, "cleaners" (CCleaner), unexpected AI/dev
      tools (e.g. Cursor). **Check the README first.** Wireshark was
      *required* (scored for updating) on a CP-18 Server image and
      *prohibited* on the Win11 one.
- [ ] Also check Windows optional features/Store apps and per-user installs
      (`AppData\Local\Programs`).

### Malware (Policy Violation)
Report: High rows in `suspicious-items.csv`, persistence findings.
- [ ] Backdoors: netcat/`nc.exe`, `tini.exe`, reverse shells, RATs,
      keyloggers. Investigate how each starts (scheduled task, Run key,
      service, Startup folder, WMI, IFEO, AppInit_DLLs). Preserve forensic
      evidence and verify the finding before manually addressing the launcher
      and payload; the script reports suspicious items for review.
- [ ] `netstat -ano` / `Get-NetTCPConnection -State Listen` → match PIDs to
      processes; anything listening that isn't a known service is suspect.
- [ ] Accessibility backdoors (sethc.exe, utilman.exe replaced or IFEO
      debugger) → `sfc /scannow`.
- [ ] Run a Defender full scan if time allows (slow; run it in the
      background).

### Prohibited Files (Policy Violation)
Report: Low/Medium rows (media, archives, credential files).
- [ ] Review media files (`.mp3`, `.mp4`…) against the README and forensic
      questions before deciding whether they are prohibited.
- [ ] Review plain-text password lists and sensitive spreadsheets privately;
      preserve evidence and avoid copying their contents into logs or reports.
- [ ] Hacking-tool archives/installers in Downloads.

### Uncategorized OS Settings
Scripts cover most of these (Remote Assistance, RDP NLA, autoplay, SMBv1,
screen lock).
- [ ] **File shares:** remove shares the README doesn't need (including
      hidden `Something$` shares). **Create** shares the README asks for, with
      the exact permissions it describes (scored on CP-18 Server).
- [ ] RDP on/off and its user list **per README**.
- [ ] NTFS permissions on sensitive folders (Everyone/Users with Write on a
      web root, share or program folder). The report lists the worst ones.

### Application Security Settings (critical services)

Per-service table of what the script fixes, only reports, and leaves to you, plus a per-image
after-the-script runbook: see **Part 4.0 / 4.0.1** of `CyberPatriot Windows guide.md`.
When you start `main.ps1` it also asks which detected roles the README requires, protects them and
their dependencies, and prints a to-do list per role at the end.
Scripts: `service-config` checks IIS, FTP, SMB, OpenSSH, RDP, DNS, DHCP,
MySQL, PHP and Apache, and offers fixes; the rest is in `service-review.csv`.
- [ ] Review each red/yellow row: it may conflict with the README (e.g.
      anonymous FTP required).
- [ ] Not scripted, check by hand when installed: **FileZilla Server**,
      **MailEnable/hMailServer**, **MS SQL** (sa disabled, no `xp_cmdshell`,
      no blank passwords, logins match README), **Tomcat**
      (`tomcat-users.xml`), **Jenkins**, **WordPress/Joomla** configs,
      **Firefox/Chrome** settings (block popups, HTTPS-only, safe browsing).
      For Firefox, `service-review.csv` prompts review of HTTPS-only, pop-up
      exceptions and updates; verify each required profile and `about:policies`.
      Honor scenario update restrictions.
- [ ] If the scenario requires SMB 3.1.1 or SMB over QUIC, verify support,
      effective configuration and required client connectivity for that Windows
      version and role; do not infer support from the practice-image answer key.
- [ ] After every change, **test the service still works**.

### Active Directory (Server DC images)
Scripts: `active-directory` category asks to require Kerberos pre-auth,
mark admins "sensitive and cannot be delegated", set machine account
quota to 0, block anonymous LDAP, and clean Pre-Windows 2000 group;
everything else is in `ad-review.csv`.
- [ ] **Domain Admins / Enterprise Admins / Schema Admins / DnsAdmins /
      Backup/Account/Server Operators**: only README admins (`dsa.msc`).
- [ ] **DCSync rights** on the domain root held by a normal user → remove
      (ADSI Edit / `dsacls ... /R user`).
- [ ] "Managed by" on privileged groups (e.g. DnsAdmins managed by Domain
      Users) → clear.
- [ ] Unconstrained delegation on servers/users, SPNs on admin accounts,
      SID history, `adminCount=1` leftovers → review.
- [ ] Custom GPOs: read their settings in `gpmc.msc`; planted GPOs re-apply
      bad settings every refresh.
- [ ] LDAP signing / channel binding: set in Default Domain Controllers
      Policy if the README doesn't rule it out.
- [ ] README tasks: create OUs, move users into OUs, create groups.
- [ ] **Never reset krbtgt** or touch the scoring/service accounts.
- [ ] AD Recycle Bin (`Get-ADObject -IncludeDeletedObjects`) often answers
      forensic questions about deleted users.

### Forensics Questions (2-4 per image, often the most points per item)
- [ ] Answer format matters: copy the exact `ANSWER:` line format. Paths,
      usernames and case must match.
- Recurring techniques:
  - Event logs: **4720** user created, **4726** deleted, **4732** added to
    group, **4781** account renamed, **4624/4625** logons, **7045** service
    installed, MsiInstaller in Application log for installs.
  - Hidden text: user/service descriptions (in the report), alternate data
    streams (`Get-Item -Stream *`), deep or deny-ACL folders (`robocopy <dir>
    NUL /L /S`), PowerShell history
    (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`).
  - Encodings: base64, hex, ROT13, rail fence, XOR; CyberChef is the
    fastest tool.
  - Hashes: `Get-FileHash -Algorithm MD5/SHA256 <file>`.
  - "Which file/folder/user…": Everything (voidtools) search, `Get-Acl`,
    `Get-SmbShare`, scheduled task XML.
  - AD: SIDs (`Get-ADUser -Identity x`), deleted objects, password hashes
    planted in SQL tables or scripts.

---

### README-dependent items (the scripts never decide these)

Every image's README differs. The scripts only act where the README is not
needed to decide (policy, firewall, defaults). Anything the README can flip is
left to you, or is asked first and skipped in unattended mode:

- [ ] Shares: the script offers to unshare non-default shares the README never
      names (definition saved first, files kept). Create/permission the shares
      the README asks for yourself:
      `New-LocalGroup 'Exec SMB Users'; Add-LocalGroupMember 'Exec SMB Users' <user>`
      `New-SmbShare -Name Exec -Path C:\Exec -FullAccess 'Exec SMB Users'`
      then `icacls C:\Exec` so NTFS matches; remove Everyone.
- [ ] Hidden shares (`Name$`): `Get-SmbShare | ? Name -like '*$'`; remove with
      `Remove-SmbShare -Name Private$` unless the README needs it.
- [ ] "Audit File Share": confirm in `auditpol /get /subcategory:"File Share"`.
- [ ] Users to create, groups to fill, Remote Desktop Users, forced password
      change at next logon: only what the README asks.
- [ ] Software to remove or update, files to delete, forensics answers:
      report-only in the scripts; use `suspicious-items.csv` and the report.
- [ ] Required services and apps: whatever the README lists stays as is.

### If the README requires a role (what changes, what to re-check)

Set the role in `cnf\scenario.psd1` (or the service picker) **before** running, then
re-test it from another machine or account after each category. "Gated" means the script
skips or asks; "automatic" means it applies regardless, so re-test.

| Role | Gated (skipped/asked) | Still automatic: re-test after | Check by hand |
|---|---|---|---|
| **IIS** (W3SVC, WAS) | Service disable, FTP/WMSvc prompts, firewall keeps the HTTP/HTTPS rules | TLS 1.0/1.1 off (old browsers or clients fail), SMBv1 off, NTLMv2-only | Browse the site; `SystemAudit` now reports app pools running as LocalSystem, Everyone/Users write on web roots, anonymous FTP; remove web shells from `uploads` folders by hand; directory browsing off |
| **RDP** | RDP user-right denies, SessionEnv/TermService kept enabled, Remote Desktop rule kept (shadow rule disabled), RDP-limit prompts | NLA, TLS security layer, high encryption, drive/printer redirection off, password saving off | Log in from a second RDP session before logging out; Remote Desktop Users = README accounts only |
| **SMB / file sharing** | LanmanServer kept, NTLM deny-all skipped, SMB idle-disconnect skipped | SMBv1 off, SMB signing, null-session restrictions | `Get-SmbShare`, `icacls` on each share folder (no Everyone/Users write), remove hidden `$` shares not in the README |
| **DNS / AD DS** | Firewall groups kept, AD fixes one prompt at a time | NTLMv2-only, signing | Zone transfers, recursion, replication, never touch krbtgt |
| **WinRM / SQL / SSH** | WinRM CIS rows skipped, service disable prompted | Firewall default-deny (named SQL instances may need SQL Browser UDP 1434) | `sa` strong or disabled, mixed mode, `xp_cmdshell` off |

If a required role stops answering after a run: `Restore-CategoryState -Category <name>`
for the category you last ran, then compare `state\<run>\execution.log`.


## 4. Avoiding penalties

- Never stop/disable/uninstall a **critical service or required app**.
- Never delete user accounts or remove an **authorized admin**; disable
  verified unauthorized accounts and preserve a usable administrator.
- Don't lock yourself out. Keep your own password unless told otherwise; the
  scripts protect your account from forced expiry.
- If points drop after a change, **undo it**. Each category saves a
  before-snapshot in `state\<run>\` (see README for the restore commands).
- Don't reboot in the middle of Windows Updates; save forensics answers
  first.

## 5. When the score stalls (point scrounging)

1. Re-read the README line by line and tick off every request.
2. Compare the category counts sheet with what you've scored. Which
   category still has missing items?
3. Go through every red/yellow row in `Hardening Review.html` again.
4. Sort `suspicious-items.csv` by Modified date; files changed near the
   image build date are planted.
5. Autoruns (Sysinternals) → hide Microsoft entries → review everything left.
6. Check each critical service's own settings (logging, TLS, anonymous
   access, default credentials, directory listing).
7. Re-check Group Policy (`gpedit.msc` / `gpmc.msc`) for settings set to
   insecure values that override registry fixes.

## 6. Useful commands

```powershell
Get-LocalUser; Get-LocalGroupMember Administrators
net user <name>; net localgroup
Get-Service | ? Status -eq Running | sort DisplayName
Get-NetTCPConnection -State Listen | select LocalPort, OwningProcess, @{n='Proc';e={(Get-Process -Id $_.OwningProcess).Name}}
Get-ScheduledTask | ? TaskPath -notlike '\Microsoft*'
Get-SmbShare; Get-SmbShareAccess <name>
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4726,4732,4781} | fl TimeCreated, Message
secedit /export /cfg C:\sec.inf; gpresult /h C:\gp.html
auditpol /get /category:*
```
