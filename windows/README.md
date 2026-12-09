# Windows General Hardening Scripts

Interactive PowerShell hardening toolkit, structured the same way as `../linux/`:
a `main.ps1` menu that runs category scripts, each with its own safety net.

## Usage

New here? Read [CyberPatriot Windows guide.md](<CyberPatriot Windows guide.md>) first: what to know per image, how to run the script, and what stays manual.

1. **Fill in `cnf\scenario.psd1`** from the README (critical services, RDP,
   no-updates). See [Scenario file](#scenario-file-cnfscenariopsd1) below.
2. Open PowerShell **as Administrator** on the target machine.
3. `Set-ExecutionPolicy Bypass -Scope Process -Force`
4. `cd windows`
5. `.\main.ps1` — pick categories by number, or type `all`.
6. Add `-WhatIf` to preview system changes: `.\main.ps1 -WhatIf` (logs and reports are still written).
7. Headless/test runs: `.\main.ps1 -Category all -Unattended` (or
   `-Category LocalPolicy,Services`). `-Unattended` answers **No** to every
   confirm prompt, and the exit code is non-zero if any category failed.

## Scenario file (`cnf\scenario.psd1`)

This file tells the scripts what the README needs kept. It only ever makes
them **more careful**: nothing in it turns on a risky change. Fill it in
right after reading the README and before the first run.

| Setting | Put here | Effect |
|---|---|---|
| `CriticalServices` | Service **names** of every critical/required service (`W3SVC`, `FTPSVC`, `LanmanServer`, `DNS`, `MSSQL$X`, `sshd`…) | Never stopped or disabled; role services in it are not even offered for disabling. Firewall: its built-in inbound rules are enabled, or a third-party service gets an allow rule for its exe. `LanmanServer`/`TermService` keep NTLM deny-all off; `LanmanServer` keeps NetBIOS on. ServiceConfig offers restart-on-failure for each. |
| `RdpRequired` | `$true` only if the README says RDP must stay available | `$true`: RDP stays on, Remote Desktop firewall rules enabled, NTLM deny-all skipped. `$false`: RDP turned off (asked first if you're on RDP or the README mentions it). |
| `RdpAllowedUsers` | Users who need RDP (with `RdpRequired = $true`) | Verified local users or explicitly qualified domain users are added by SID; existing group members are not removed. |
| `DefaultPassword` | A password that passes the policy (14+, upper/lower/digit/symbol) | Required when Accounts creates or resets users (after asking). Never applied to you. |
| `NoUpdates` | `$true` if the README says not to update | Skips update settings, app updates, update checks and Defender signature updates; Windows Update isn't forced to Automatic. |

**How to fill it in**
1. Read the README's critical-services line, then find each service's name:
   `Get-Service | Sort-Object DisplayName | Format-Table Name, DisplayName`
   (e.g. "IIS" = `W3SVC` + `WAS`, "SMB/file sharing" = `LanmanServer`,
   "SQL Server" = `MSSQLSERVER` or `MSSQL$<instance>`).
2. Edit with Notepad: strings in `'single quotes'`, lists as `@('a', 'b')`,
   `$true`/`$false`.
3. Preview: `.\main.ps1 -WhatIf`. The log line `Scenario: N critical
   service(s)` and `Protected by cnf\scenario.psd1` show what was picked up.

**Guards against mistakes:** a missing scenario file, a syntax error, or a service name that matches
nothing installed, stops the run and asks before continuing without that
protection (`-Unattended` stops). Display names are converted to service
names automatically. The README is read for users only, so list critical
services here by hand; the CyberPatriot scoring service (`CSSClient`) is
always protected.

**What it does *not* do**
- It does not guarantee every critical service is running. The Services
  category attempts to restore some disabled or stopped automatic services;
  verify their status and functionality in `services.msc` and the application.
- It doesn't hold **users/admins**: those come from the README and every
  account change is asked first.
- It doesn't hold **required applications**. The scripts never uninstall
  software, so there's nothing to protect. The *Installed software* table
  in the review report marks each program as mentioned/not mentioned in the
  README so you can decide. If a required app runs as a service (FileZilla
  Server, MySQL, Apache, Tomcat), list that service in `CriticalServices`
  so it isn't stopped and its firewall access is kept.

## Review report

Every run (including `-WhatIf`) writes `state\<run>\ReviewReport.html` and
tries to copy it to your Desktop as **`Hardening Review.html`**. If that name
already exists, a numbered name is used instead. The report is read-only: one
page listing everything that needs a human decision, colour-coded
(red = likely wrong, yellow = check):

- **README summary**: authorized admins and users, "(you)", critical services.
- **Users vs README**: every account's role in the README, admin
  membership, enabled state, password age and description, with a suggested
  action (not listed → verify and disable? standard user in Administrators, disabled
  authorized account, old or not-required password, look-alike names).
  Authorized users with no account are listed separately.
- **Groups**: privileged groups holding non-authorized users, plus every
  custom group and its members, noting whether the README mentions it.
- **Forensic questions**: each question file on any Desktop, and whether
  it's answered yet.
- **Forensic hints**: free text planted in places that normally hold none,
  such as user descriptions and plain-text descriptions on Windows' own
  services.
- **Application settings** that answer keys score, such as FileZilla's
  minimum TLS version and risky `sshd_config` options.
- **System audit findings** from `SystemAudit`.

## What it does

Each category script backs up the exact state it's about to touch before
changing anything (see `state\<timestamp>\`), so a bad run can be undone
manually with the matching restore command (`secedit`, `auditpol`,
`netsh advfirewall`, or the saved service/registry values).

Categories included: Accounts, UserAudit, SystemAudit, Applications, Local
Policy, Audit Policy, Firewall, Services, ServiceConfig, Administrative
Templates, Defender & Malware, Features, Updates & Cleanup, Active Directory.

`ActiveDirectory` runs on domain controllers only (skipped elsewhere) and
uses LDAP directly, so it works even when AD Web Services is disabled.
Ask-first: require Kerberos pre-authentication, clear reversible
encryption / password-not-required / DES flags, mark privileged accounts
"sensitive and cannot be delegated", `ms-DS-MachineAccountQuota` = 0, block
anonymous LDAP (only the 7th `dSHeuristics` character), remove Anonymous
Logon/Everyone from Pre-Windows 2000 Compatible Access. Account-flag and
admin-delegation changes exclude protected identities and require confirmation
that accounts are not used by services or tasks on other domain computers.
If local identity discovery is incomplete, those findings are review-only.
Report-only
(`state\<run>\ActiveDirectory\ad-review.csv` + review report): privileged
group membership vs README admins, "Managed by" on those groups, DCSync and
full-control rights on the domain root / AdminSDHolder, delegation, SPNs on
users, SID history, orphaned `adminCount`, krbtgt age, LDAP signing and
channel binding, Recycle Bin, fine-grained password policies, custom GPOs.
krbtgt, the scoring engine's accounts and Guest are never changed.

`ServiceConfig` hardens the *configuration* of server roles that are
installed. It never stops, disables or uninstalls anything. Every check goes
to `state\<run>\ServiceConfig\service-review.csv` and the review report.
Fixes are offered per service (ask-first). Config files are backed up to
`ServiceConfig\backup\` and, for sshd and Apache, syntax-checked with the
program itself (rolled back if rejected).

| Role | Fix offered | Report only |
|---|---|---|
| IIS | directory browsing, detailed errors, X-Powered-By / Server headers, logging | anonymous auth, WebDAV |
| IIS FTP | anonymous logon | SSL requirement (needs a certificate) |
| SMB | SMB1, signing, encryption; Everyone/Guest write on shares → read | which shares exist |
| OpenSSH | empty passwords, rhosts, X11, auth tries, grace time, logging | password auth, port, allow/deny users |
| Remote Desktop (if on) | NLA, TLS, high encryption | Remote Desktop Users members |
| DNS Server | zone transfers, insecure dynamic updates, version query, scavenging, plugin DLL | recursion |
| DHCP Server | audit log, conflict detection, name protection | AD authorization |
| MySQL/MariaDB | `local_infile=0` | TLS requirement, bind address |
| PHP | expose_php, display_errors, allow_url_include, log_errors, exec-style functions, httponly cookies | — |
| Apache | ServerTokens, ServerSignature, TRACE, directory listing | `Options All` |
| FileZilla Server | — | AutoBan and administration authentication: review in its console, without reading secrets |
| Chrome | — | HTTPS policy evidence and manual effective-state review (including exceptions) |
| Firefox | — | Review HTTPS-only, pop-up and update settings per profile and active policies |
| MailEnable, hMailServer, SQL Server, Tomcat | — | presence (configure in their consoles) |
| Critical + role services | restart on failure | — |

Policy values are chosen to land inside every range seen in practice-image
scoring configs, which is why some are stricter than the checklist's
"Requirements" list: minimum password length 14, minimum age 5 days,
history 24, lockout at 10 attempts, and *all* audit categories set to
Success+Failure (legacy "Audit Logon Events"-style checks only pass when
every subcategory is on).

`SystemAudit` is detection-only like `UserAudit`. It lists what the answer
keys keep scoring but that is too scenario-specific to delete blind:
- hidden (SDDL-hidden) services, services non-admins can reconfigure, and
  services running from user-writable folders
- AMSI, SIP and LSA providers not signed by Microsoft
- Winlogon Shell/Userinit hijacks, IFEO debuggers and silent-exit monitors
- DNS plugin DLLs, native/32-bit Run keys, Startup folders and suspicious task
  commands (including tasks under Microsoft-named folders)
- permanent WMI command/script consumers and their filter bindings
- registry-backed TCP port forwarding (`netsh interface portproxy`)
- disabled critical services whose registry permissions lack a direct SYSTEM
  write grant or contain a SYSTEM write denial
- non-default or Everyone-accessible shares
- listeners outside `C:\Windows`
- known hacking, remote-access and P2P tools
- media/archive files in user profiles
- PATH folders that non-admins can write to
- a tampered Defender service

The full list lands in `state\<run>\SystemAudit\findings.txt`.

For suspected backdoors, review the finding, referenced executable/script,
network activity and scenario README before remediation. Persistence may live
in services, registry startup values, WMI subscriptions or tasks; deleting a
payload alone can leave its launcher behind. Registry entries and unsigned
files can also be legitimate. Preserve forensic evidence and export the exact
configuration before making a manual change; do not bulk-delete registry keys.
WMI query failures are reported as incomplete coverage. User startup inspection
covers loaded user registry hives only, not every offline profile.

If a critical service cannot be enabled, inspect both its service permissions
(`sc.exe sdshow <service>`) and its registry key permissions under
`HKLM\SYSTEM\CurrentControlSet\Services`. Registry findings show SYSTEM ACE
evidence, not a complete effective-access calculation. Export the affected key
and record its ACL before considering a repair against a trusted baseline for
the same Windows version and role. The script does not reset service ACLs;
group membership, privileges and service protection also require review.

`UserAudit` is detection-only. It lists local accounts and checks direct
Administrators membership by SID. If group membership or a user SID cannot be
read, administrator status is unknown and must be reviewed manually. It finds
the scenario README on any profile's Desktop:
`.txt`/`.rtf`/`.docx`/`.html` files are read, a `.url` shortcut is
followed, and a `.pdf` is opened for you in interactive runs. Preview and
unattended runs leave PDFs unopened. It then parses the README's
*Authorized Administrators* and *Authorized Users* lists and reports:
- accounts that aren't on either list
- admins who should be standard users, and authorized admins who aren't admins
- authorized accounts that are disabled or missing
- look-alike names containing invisible characters

If the lists can't be parsed, it falls back to flagging names that never
appear in the README. It never creates, deletes,
enables, disables, or regroups anything itself.

## CIS baseline (`CisBaseline`)

`cnf\cis-items.psd1` lists extra registry settings drawn from the CIS Windows 11 and Server 2022
benchmarks (cross-checked against the HardeningKitty lists; used as data only). CIS is a reference,
not a mandate: only settings that are not already compliant are shown, `safe` items get one prompt per
area, `ask` items get their own prompt with what they can break, and a stricter existing value is kept.
Windows 11-only rows are skipped on a server (or when the OS type can't be read), rows tied to a
required service (WinRM, LanmanServer, WerSvc) are skipped, a value of the wrong registry type counts as
not compliant, and an unattended run changes nothing. A logon banner is offered only when automatic logon
is off, and the lockout prompt never loosens a threshold that is already 1-9. Edit the file to add or remove rows.

## Rolling back a category

Restore is manual, on purpose — nothing auto-reverts on failure. Find the
run's timestamp folder under `state\`, then, from an elevated PowerShell
prompt with the lib modules imported (`Import-Module .\lib\*.psm1 -Global`):

```powershell
Restore-CategoryState -Category LocalPolicy    -SnapshotDir 'state\<timestamp>\LocalPolicy'
Restore-CategoryState -Category AuditPolicy    -SnapshotDir 'state\<timestamp>\AuditPolicy'
Restore-CategoryState -Category Firewall       -SnapshotDir 'state\<timestamp>\Firewall'
Restore-CategoryState -Category Services       -SnapshotDir 'state\<timestamp>\Services'
Restore-CategoryState -Category AdminTemplates -SnapshotDir 'state\<timestamp>\AdminTemplates'
# CisBaseline works the same way: -Category CisBaseline -SnapshotDir 'state\<timestamp>\CisBaseline'
Restore-CategoryState -Category Defender       -SnapshotDir 'state\<timestamp>\Defender'
```

The LocalPolicy restore covers password policy *and* User Rights Assignment
(the snapshot is a full `secedit /export`). The Defender restore puts back the
registry values it changed or removed (policy overrides, exclusion
policies, IFEO debuggers); `mppreference.json` next to it records the old Set-MpPreference
state, including any exclusions removed, for manual re-adding. Account changes
(`Accounts\users.csv` is a reference copy) and Updates are undone by hand
(e.g. `net user Guest /active:yes`).

Registry restores also restore matching entries from this run's saved local
Group Policy files when available. The saved policy reflects the start of the
run; if multiple categories changed the same entry, restoring one category
can revert that entry to its pre-run value. Other policy entries are preserved. Check
the effective settings after a policy refresh; domain policy may override them.

The scenario README is found on any Desktop (`.txt/.rtf/.docx/.html/.url/.lnk`,
"readme" anywhere in the name) or in `C:\CyberPatriot\` / `C:\aeacus\assets\`.
This toolkit's own folder is ignored, so running it from the Desktop is fine.
The scoring client's Defender exclusion (`C:\CyberPatriot\`) is never removed.

Built-in safeguards (learned from running on real images):
- **No lockout from the new password policy.** When the maximum password
  age is applied, the account running the script, the README's "(you)"
  and the auto-login user are set to "password never expires" if their
  password is already older than the new maximum. Otherwise they'd be
  forced to change it at the next logon, and auto-login stops working. This
  matters on domain controllers, where `net accounts` changes the *domain*
  policy.
- **System accounts are never touched** by password resets, deletion or
  expiry changes: `krbtgt`, the scoring engine's accounts (Magistrate,
  CCS/CyberPatriot, Aeacus, …) and any account a service or scheduled task
  runs as.
- **"Do not update" is set by hand.** When the README says not to
  update the machine, set `NoUpdates = $true` in `cnf\scenario.psd1` and all
  update settings, app updates and update checks are skipped. Otherwise the
  script configures automatic downloads with notification before installation
  (AUOptions 3), rather than scheduling unattended installs. Domain/MDM and
  existing deadline policies can override this; verify effective settings. App
  installers can have their own restart behavior.
- **Service stops are time-limited.** If a service does not stop normally,
  its process is left intact and the issue is logged for manual review. A
  requested service restart is not attempted after a failed stop. Some
  management tools such as `dnscmd` also have time limits.

## Safety tiers

- **Applies automatically**: firewall, audit policy, Defender, password/lockout
  policy, Security Options/UAC, a selected low-risk service, and disabling
  Administrator (only once a precondition confirms another
  *enabled* admin account exists). These actions do not disable services listed
  in `cnf\scenario.psd1`'s `CriticalServices`. This tier also undoes common
  planted vulns:
  - Core services (EventLog, Firewall, Defender, Dhcp, Windows Update, and any
    `CriticalServices`) that were set to *Disabled* go back to their default start type.
    Firewall services are handled by Firewall only, after backup and required
    access checks; Services does not bypass those checks. If existing firewall
    policy cannot be inspected safely, the category stops for manual review.
  - User rights (confirmation required): sensitive rights (Act as part of the OS, Debug programs,
    Load drivers, …) are reset to exact lists. Everyone, Anonymous and Guest
    are pruned from all other rights, and Guests are added to the Deny rights.
    Service accounts are protected for service logon only; other assignments
    may be needed by roles and must be reviewed before approval.
  - Defender: policy values that disable protections are set to their
    protective value (e.g. "Turn off real-time protection" = Disabled),
    not just deleted, since answer keys score the policy state. All
    exclusions are removed, and each one is logged first.
  - Local Group Policy (`C:\Windows\System32\GroupPolicy\*\Registry.pol`)
    is kept in step. When it enforces a value a script changes, the entry is
    updated or removed too. Otherwise the next policy refresh (reboot,
    `gpupdate`, or roughly every 90 minutes) silently re-applies the planted
    value. The original `.pol` files are saved to `state\<run>\GroupPolicy\`.
  - Policies that blind the operator are removed: Windows Security pages
    hidden via UILockdown/Hide*, and MMC snap-in restrictions that block
    tools like services.msc.
  - Exploit Protection system defaults (DEP, SEHOP, bottom-up/high-entropy
    ASLR) switched back on when an image has turned them off. The old
    settings are saved to `AdminTemplates\mitigations-before.xml`.
  - Firewall prepares required access before default-deny. The standard
    rule group for each critical Windows service is enabled (File and
    Printer Sharing for LanmanServer, Remote Desktop, IIS, FTP, DNS,
    OpenSSH). Third-party critical services get an allow rule for their
    own program.
  - Accessibility IFEO `Debugger` backdoors (sethc, utilman, …).
  - Per-user "password not required", "never expires" and "cannot change password".
    The primary/auto-login account (and the README's "(you)" user) keeps its
    non-expiring password, since READMEs warn that changing it can lock you out.
- **Critical services are set by hand** in `cnf\scenario.psd1`; `CSSClient`
  (the scoring client) is always protected.
- **Asks first, one "y" each** (what the review report lists, turned into fixes):
  - *User rights and ASR rules*: review role dependencies before enabling changes.
  - *Boot DEP*: offered only when the OS volume is positively verified fully
    decrypted; check required application compatibility. A failed or ambiguous
    encryption query leaves boot configuration unchanged.
  - *Accounts vs README*: disable (never delete) accounts the README doesn't list, remove
    non-admins from Administrators, add missing admins, enable disabled
    authorized accounts, and create missing accounts. Group membership changes
    use local user SIDs and resolve the built-in Users group by SID. If a newly
    created account cannot be added to its groups, it remains for manual review
    and the category reports the failure.
  - *Passwords*: give **every local user except you** (the account running
    the script, plus the README's "(you)") a new password. This works even
    without a readable README. The password is `DefaultPassword` in
    `cnf\scenario.psd1` (set a valid value before running). It must be
    14+ characters with upper, lower,
    digit and symbol. An empty or invalid value stops account creation and resets.
  - *Backdoors*: scheduled tasks and Run keys that launch scripts from user,
    ProgramData or Temp folders are reported for investigation; the script
    does not delete tasks or move files based on this heuristic.
  - *Applications*: set FileZilla's minimum TLS to 1.3.
  - *Scenario services*: web/FTP server, SNMP, Telnet, Remote Registry,
    Routing and Remote Access, Print Spooler, connection sharing, network
    discovery, Bluetooth, remote auto-connection and media sharing are offered
    for disabling together (skip any the README needs). Remote Desktop
    denial and the NTLM "deny all" restriction are also asked.
  - *App updates*: not done by the script; update apps by hand (see the checklist).
- **Asks first (session-safety)**: RDP denial when your *current* session is itself on RDP,
  disabling SSH/WinRM when it looks like your only path in, renaming
  Administrator/Guest (needs you to supply new names anyway), disabling
  autologon (and its plaintext stored password), and "only elevate signed
  executables" (blocks unsigned installers afterwards). RDP's actual
  on/off state is driven by `RdpRequired` in the scenario file, not guessed.
- **Reports, never acts**:
  - *Software*: nothing is ever uninstalled. Third-party programs the
    not known to be required, hacking/remote-access/P2P tools, and copied-in
    tool folders are listed in the log, the review report and
    `state\<run>\Applications\software-review.csv`, with each program's
    uninstall command.
  - *Files*: a system-wide inventory of potentially malicious or unwanted
    files is written to `state\<run>\SystemAudit\suspicious-items.csv`. It
    covers user folders, Public, ProgramData, non-standard `C:\` folders,
    Temp, and binaries planted in System32/SysWOW64. Each row has a
    severity (High/Medium/Low), category, path, reason, signature, size, date
    and hash. It catches exploit/tool names, double extensions, unsigned
    programs, scripts, credential files, hidden files, alternate data
    streams, extensionless notes, media, archives and Defender detections.
    Nothing is moved or deleted. Filter it with
    `Import-Csv suspicious-items.csv | Where Severity -eq High`.
  - `UserAudit.ps1` cross-checks local accounts
  against the README it finds on the Desktop and logs a warning for anything
  that looks off — it never deletes or demotes an account itself, since
  removing the wrong one is worse than leaving a wrong one in place. It's a
  text-presence check, not comprehension, so treat it as a prioritized
  starting point, not a replacement for reading the README yourself.
- **Not automated at all**: Device Guard / Credential Guard / LSA protection
  (RunAsPPL sets a UEFI lock) / Secure Boot settings and bulk software uninstalls — these need a reboot or manual
  judgment to undo safely, so they're left out of the script entirely.

## Notes

- Nothing here touches git — no commits, no pushes, ever.
- `state\` holds per-run backups and logs; it's local-only, not meant to be committed.
- Based on `CyberPatriot Windows checklist.md`; not every line item in that
  checklist is implemented — see the tiers above for why.
