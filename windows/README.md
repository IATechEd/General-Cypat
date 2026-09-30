# Windows General Hardening Scripts

Interactive PowerShell hardening toolkit, structured the same way as `../linux/`:
a `main.ps1` menu that runs category scripts, each with its own safety net.

## Usage

1. **Fill in `cnf\scenario.psd1`** with critical services that must not be
   touched and whether RDP is required, per the scenario README. Skipping
   this means Services.ps1 runs with no scenario-specific protection.
   (Authorized users/admins aren't configured here — see UserAudit below.)
2. Open PowerShell **as Administrator** on the target machine.
3. `Set-ExecutionPolicy Bypass -Scope Process -Force`
4. `cd windows`
5. `.\main.ps1` — pick categories by number, or type `all`.
6. Add `-WhatIf` to preview every change with nothing applied: `.\main.ps1 -WhatIf`
7. Headless/test runs: `.\main.ps1 -Category all -Unattended` (or
   `-Category LocalPolicy,Services`). `-Unattended` answers **No** to every
   confirm prompt, and the exit code is non-zero if any category failed.

## Review report

Every run (including `-WhatIf`) ends by writing **`Hardening Review.html` to
your Desktop** (and `state\<run>\ReviewReport.html`). It's read-only: one
page listing everything that needs a human decision, colour-coded
(red = likely wrong, yellow = check):

- **README summary**: authorized admins and users, "(you)", critical services.
- **Users vs README**: every account's role in the README, admin
  membership, enabled state, password age and description, with a suggested
  action (not listed → remove? standard user in Administrators, disabled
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
Policy, Audit Policy, Firewall, Services, Administrative Templates, Defender &
Malware, Features, Updates & Cleanup.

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
- DNS plugin DLLs, Run keys, Startup folders and non-Microsoft scheduled tasks
- non-default or Everyone-accessible shares
- listeners outside `C:\Windows`
- known hacking, remote-access and P2P tools
- media/archive files in user profiles
- PATH folders that non-admins can write to
- a tampered Defender service

The full list lands in `state\<run>\SystemAudit\findings.txt`.

`UserAudit` is detection-only. It lists every local account (enabled/admin
status) and finds the scenario README on any profile's Desktop:
`.txt`/`.rtf`/`.docx`/`.html` files are read, a `.url` shortcut is
followed, and a `.pdf` is opened for you. It then parses the README's
*Authorized Administrators* and *Authorized Users* lists and reports:
- accounts that aren't on either list
- admins who should be standard users, and authorized admins who aren't admins
- authorized accounts that are disabled or missing
- look-alike names containing invisible characters

If the lists can't be parsed, it falls back to flagging names that never
appear in the README. It never creates, deletes,
enables, disables, or regroups anything itself.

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
Restore-CategoryState -Category Defender       -SnapshotDir 'state\<timestamp>\Defender'
```

The LocalPolicy restore covers password policy *and* User Rights Assignment
(the snapshot is a full `secedit /export`). The Defender restore puts back the
registry values it changed or removed (policy overrides, exclusion
policies, IFEO debuggers); `mppreference.json` next to it records the old Set-MpPreference
state, including any exclusions removed, for manual re-adding. Account changes
(`Accounts\users.csv` is a reference copy) and Updates are undone by hand
(e.g. `net user Guest /active:yes`).

## Safety tiers

- **Applies automatically**: settings that are fully reversible and can't
  cut your own session — firewall, audit policy, Defender, password/lockout
  policy, Security Options/UAC, obviously-unneeded services, Print Spooler,
  and disabling Administrator (only once a precondition confirms another
  *enabled* admin account exists). None of these ever touch a service listed
  in `cnf\scenario.psd1`'s `CriticalServices`. This tier also undoes common
  planted vulns:
  - Core services (EventLog, Firewall, Defender, Dhcp, Windows Update, and any
    `CriticalServices`) that were set to *Disabled* go back to their default start type.
  - User rights: backdoor-only rights (Act as part of the OS, Debug programs,
    Load drivers, …) are reset to exact lists. Everyone, Anonymous and Guest
    are pruned from all other rights, and Guests are added to the Deny rights.
    Service/app accounts are left in place, so IIS and SQL keep working.
    Individual users holding a right directly are logged as `REVIEW`.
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
    settings are saved to `AdminTemplates\exploit-protection-before.xml`.
  - Firewall default-deny never cuts off a critical service. The standard
    rule group for each critical Windows service is enabled (File and
    Printer Sharing for LanmanServer, Remote Desktop, IIS, FTP, DNS,
    OpenSSH). Third-party critical services get an allow rule for their
    own program.
  - Accessibility IFEO `Debugger` backdoors (sethc, utilman, …).
  - Per-user "password not required", "never expires" and "cannot change password".
    The primary/auto-login account (and the README's "(you)" user) keeps its
    non-expiring password, since READMEs warn that changing it can lock you out.
- **Critical services come from the README too**: a `Critical Services:` list
  in the README is merged into `CriticalServices` automatically, and
  `CSSClient` (the scoring client) is always protected.
- **Asks first, one "y" each** (what the review report lists, turned into fixes):
  - *Accounts vs README*: delete accounts the README doesn't list, remove
    non-admins from Administrators, add missing admins, enable disabled
    authorized accounts, create missing accounts, and set new strong
    passwords for every authorized user except you. Generated passwords are
    saved to `state\<run>\Accounts\new-passwords.txt`.
  - *Backdoors*: scheduled tasks and Run keys that launch a script from a
    user/ProgramData/Temp folder. The task is deleted and the script is
    moved into `state\<run>\Quarantine\`, not deleted. If the script sits in
    a non-standard folder (usually next to its payload, e.g. a `.jar` plus a
    bundled JRE), the whole folder is quarantined, and anything running from
    it is stopped first.
  - *Applications*: uninstall prohibited-looking software (hacking,
    remote-access, P2P tools) that the README doesn't mention, via its silent
    uninstaller, and set FileZilla's minimum TLS to 1.3.
- **Asks first (session-safety)**: RDP denial when your *current* session is itself on RDP,
  disabling SSH/WinRM when it looks like your only path in, renaming
  Administrator/Guest (needs you to supply new names anyway), disabling
  autologon (and its plaintext stored password), and "only elevate signed
  executables" (blocks unsigned installers afterwards). RDP's actual
  on/off state is driven by `RdpRequired` in the scenario file, not guessed.
- **Reports, never acts**: `UserAudit.ps1` cross-checks local accounts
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
