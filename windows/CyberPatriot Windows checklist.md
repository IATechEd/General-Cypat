# CyberPatriot Windows Checklist

## How to use

Use this on Windows 11 or Server 2022 when the round allows scripts. Work the stages in order.
The manual checklist has the step-by-step settings; this one covers the script run and what is left after it.

- `[README]` depends on the scenario. Check the image README before you change it.
- `[PAUSE]` can break access or destroy evidence. Finish the stated check first.
- `[DC]` applies to domain controllers only.

## 1. Before the script

- [ ] **[PAUSE] Before changing anything**, open every Desktop forensics question.
      Save answers in the requested format or record where to find each remaining answer.
- [ ] [README] Write down the primary login, authorized admins and users, required services and apps, requested changes, and bans.
      Check the notes against the whole image README. Follow the Desktop shortcut if it opens a web page or PDF.
- [ ] Capture the starting score, category counts, and README. Open the screenshots and check that each is readable.
- [ ] Identify the host with `Get-CimInstance Win32_ComputerSystem | Select-Object Domain, PartOfDomain, DomainRole`.
      Record DC (4 or 5), member server (3), standalone server (2), or workstation (0 or 1).
- [ ] Inventory installed roles. On Server 2022 use `Get-WindowsFeature | Where-Object Installed`.
      Match the README roles to service names with `Get-Service`. Check listeners with the command in stage 7.
- [ ] [README] Set `CriticalServices` in `cnf\scenario.psd1`. Use installed service names,
      such as `@('W3SVC', 'WAS', 'LanmanServer')`. Match every entry to `Get-Service`.
- [ ] [README] Set `RdpRequired = $true` if RDP must stay available. Check `RdpAllowedUsers` against the README.
      List local names or qualified domain names. Including `TermService` in `CriticalServices` also makes RDP required.
- [ ] [README] Set `NoUpdates = $true` if the README forbids updates. Check the scope of the ban.
      With this flag set, skip manual update work too. The script skips Defender signature updates.
- [ ] Set `DefaultPassword` if you plan to let Accounts create or reset users. Check for 14+ characters with uppercase,
      lowercase, a digit, and a symbol. Use the configured shared password.
- [ ] Do the first-pass user, group, policy, firewall, Defender, and service work by hand.
      Follow `CyberPatriot Windows manual checklist.md` and use its checks before previewing.

## 2. Running the script

- [ ] **[PAUSE] Before applying changes**, prove you can sign in and elevate with a second authorized admin.
      Open the console if you are on RDP. Keep your current session open.
- [ ] Open Windows PowerShell 5.1 as Administrator in the toolkit folder. Confirm `Test-Path .\main.ps1` returns `True`.
- [ ] Set the process execution policy with `Set-ExecutionPolicy Bypass -Scope Process -Force`.
      Check `Get-ExecutionPolicy -Scope Process` reports `Bypass`.
- [ ] Run `.\main.ps1 -WhatIf` first. Enter `all` at the category menu. Review the plan in `state\<run>\execution.log`.
      Match the critical-service count, RDP flag, and selected roles to your notes. Preview writes only logs and reports.
- [ ] [README] Select required roles at the picker during preview and each real run. Add unlisted required services by name.
      Check the log for the role list. The picker protects dependencies for that run and leaves `scenario.psd1` alone.
- [ ] Apply with `.\main.ps1`. Pick one category at a time by number or name and check its summary for `OK`.
      If CMD, Registry Editor, or Task Manager is blocked, run `Defender` first after preview and reopen the tool.
- [ ] [README] Answer `n` to changes that would break required access or violate the README. Otherwise answer `y`
      after checking the target and dependencies.
- [ ] **[PAUSE] Before approving boot DEP**, verify the OS drive is fully decrypted and required apps support DEP AlwaysOn.
      Say `n` if either check is unresolved.
- [ ] Retest each required role after each category using stage 4. Stop on the first failure and use stage 5.
- [ ] Open the latest Desktop `Hardening Review.html` or numbered copy. Match it to the run in `execution.log`.
      If the Desktop copy is missing, open `state\<run>\ReviewReport.html`.

The selected categories can apply password and lockout policy, auditing, security options, firewall profiles,
Defender policy, UAC, and exploit protection without a separate prompt. Read the preview for conflicts.
Keep Everyone in “Access this computer from the network” if the README requires guest or anonymous share access.
Run `SystemAudit` for inventory only. `CisBaseline` asks by area or item. `-Unattended` skips the role picker and answers `n` to confirmation prompts.

## 3. After the script

- [ ] **[PAUSE] Before removing or quarantining anything**, check the forensics notes.
      Save the evidence and confirm you can still read it. Keep passwords out of logs and screenshots.
- [ ] Clear red rows in `Hardening Review.html`. Verify each fix in Windows or record the README exception.
- [ ] Clear yellow rows the same way once the red rows are handled. Use the matching run's CSVs for details.

Under `state\<run>\`, use `Applications\software-review.csv`, `SystemAudit\suspicious-items.csv`,
`SystemAudit\findings.txt`, `ServiceConfig\service-review.csv`, and [DC] `ActiveDirectory\ad-review.csv`.
Open `execution.log` to confirm which categories ran.

### Accounts, software, and files

The script reports software and file findings for manual removal.

- [ ] **[PAUSE] Before changing an account**, confirm its exact identity and service/task use. Resolve unknown principals first.
      Keep the primary login, auto-logon, the scorer, service/task accounts, and a tested administrator.
- [ ] [README] Disable verified unauthorized accounts. Never delete them. Confirm the accounts still exist and are disabled.
- [ ] [README] Reconcile the roster. Verify enabled users, admin rights, custom group memberships, and requested accounts
      against the README. Check look-alike names and review Guest and built-in Administrator separately.
- [ ] [README] Check exempt and resettable accounts for password expiry and password-required flags.
      Require a password change at next logon only if requested. Verify account Properties.
- [ ] [README] Uninstall confirmed prohibited software by hand. Check installed apps, Store apps, optional features, and
      `AppData\Local\Programs`. Verify it is gone and required apps still open. The report's uninstall entries are leads.
- [ ] [README] Remove confirmed prohibited media, archives, and installers by hand after forensics. Verify the exact path is gone.
      Review credential files privately. A recent modified date is a lead.

### Services, policy, and updates

- [ ] Check required services in `services.msc`. Verify they run when needed and have the required startup type.
      Test roles in stage 4 and check other required apps through their normal workflow.
- [ ] Check effective Account Policy, Local Policy, and auditing after policy refresh. Compare `secpol.msc` and `auditpol`
      with `gpresult`. [DC] Check Default Domain Policy and Default Domain Controllers Policy in `gpmc.msc`.
- [ ] Review inbound firewall allow rules. Match allowed ports and executable paths to required services or known software.
- [ ] [README] Check each installed app's security settings in its console, including FileZilla Server, MailEnable, hMailServer,
      Tomcat, Jenkins, and CMS apps when present. Check browser pop-up, HTTPS-only, and safe browsing settings per required profile.
- [ ] [README] Install permitted Windows updates in Settings → Windows Update. Verify Update History.
      Verify effective download-and-notify policy and check for a pending restart.
- [ ] [README] Update required apps by hand with the built-in updater or vendor installer. Verify the new version and launch
      the app. Check its auto-update setting where available. For Firefox, also check each profile and `about:policies`.

### Malware and forensics

- [ ] **[PAUSE] Before a malware fix or scan**, save evidence for known suspects. Record the path, hash, signer, and launcher.
      Open the saved evidence and verify that the launcher export is readable.
- [ ] Trace unknown listeners to processes with stage 7. Check their executable paths and confirm what starts them.
- [ ] Disable confirmed malicious launchers by hand. Check services, tasks, Run keys, Startup folders, WMI, and IFEO.
      Verify the launcher can no longer start the payload.
- [ ] Remove the confirmed payload after saving evidence. Rerun `SystemAudit` and check that it stays gone.
- [ ] Repair tampered system files with `sfc /scannow` if indicated. Check the result and the repaired file's signature.
- [ ] Run a Defender full scan if time allows. Check Protection History for findings and confirm required apps still work.
- [ ] Reopen each forensics answer after cleanup. Verify the requested `ANSWER:` format, spelling, paths, and case.
      If stuck, check event logs, account/service descriptions, alternate streams, history, and [DC] AD Recycle Bin.

## 4. If the README requires a role

- [ ] **[PAUSE] Before editing a role by hand**, test it from the required client or account and save its current settings.
      Keep a known working session for remote access changes.

The role picker covers the services it lists. Add separate roles such as IIS FTP when required.
The automatic column applies when you run the relevant category.

| [README] Role | Gated by the script | Still automatic | Check by hand and retest |
|---|---|---|---|
| IIS (`W3SVC`, `WAS`) | Required IIS stays enabled. Review FTP and `WMSvc` protections or stop prompts. Firewall keeps HTTP/HTTPS rules. ServiceConfig asks before changing directory browsing or anonymous FTP. | Inbound Schannel TLS 1.0/1.1 off, SMBv1 off, NTLMv2 only. Legacy clients can fail. | Browse the site from a client. Confirm directory browsing is off. Check bindings and app pool identity. Review `SystemAudit` findings for LocalSystem pools, Everyone/Users write access to web roots, and anonymous FTP. Remove confirmed web shells from upload folders only after saving evidence. |
| RDP | Required RDP keeps `SessionEnv` and `TermService` protected, keeps the Remote Desktop allow rules, and skips the RDP-off prompt. User-right changes ask first. | NLA, TLS security layer, high encryption, drive/printer redirection and password saving off. Firewall blocks stock RDP shadowing. | Match Remote Desktop Users to the README. Check session limits and firewall scope. Sign in from a second RDP session before closing the first. |
| SMB / file sharing | Required `LanmanServer` stays enabled. NTLM deny-all and the CIS idle-disconnect setting are skipped. Review prompts for unsharing and SMB encryption or minimum dialect. | SMBv1 off, client/server signing required, null-session restrictions. | Compare `Get-SmbShare` and `Get-SmbShareAccess` with the README. Check folder ACLs with `icacls` for unwanted Everyone/Users write access. Remove only confirmed unneeded custom shares, including hidden shares. Keep built-in shares. Read or write a test file over the share as an authorized user. |
| DNS / AD DS | Required DNS/AD firewall groups stay open. Review DNS and [DC] AD fixes one prompt at a time, including LDAP signing. | NTLMv2 only and SMB signing. | Check zone transfers, recursion, and secure dynamic updates. Resolve a required name from a client. [DC] Test domain sign-in and check replication with `repadmin /replsummary` if there are multiple DCs. Leave `krbtgt` and machine accounts alone. |
| WinRM / SQL / SSH | Required WinRM skips the matching CIS rows. Required services are protected from disable offers. OpenSSH config fixes ask first. | Inbound firewall default-deny after required access checks. Named SQL instances that use SQL Browser may need UDP 1434. | Run a command in the required WinRM or SSH session. Connect to the actual SQL instance as a required login and run `SELECT 1`. Check mixed mode against the README, keep `sa` disabled or set a strong password, and verify `xp_cmdshell` is off. |

### Role follow-up

- [ ] [README] Create requested SMB shares and groups with the named access. Verify share and NTFS permissions.
- [ ] [README] Check required SMB 3.1.1 or QUIC support on this Windows version. Verify the protocol from a required client.
- [ ] [README] Check File Share auditing with `auditpol /get /subcategory:"File Share"`. Match it to the requested settings.
- [ ] [DC] Review privileged groups in `dsa.msc`, including Domain, Enterprise, and Schema Admins, DnsAdmins, and operator groups.
      Compare actual membership with the README and review unexpected nested memberships.
- [ ] [DC] Review `ad-review.csv` for DCSync rights, privileged group managers, delegation, user SPNs, SID history,
      and stale `adminCount`. Check flagged ACLs and account settings directly before changing them.
- [ ] [DC] Review custom GPOs and LDAP channel binding. Verify effective policy after refresh and test required LDAP clients.

## 5. Final check

- [ ] **[PAUSE] If a role broke or points dropped**, find the last related change in `state\<run>\execution.log`.
      Undo it using the matching snapshot, then rerun the failed role test or reload the score.
- [ ] Test all required services from another authorized account or client. Complete the actual operation in stage 4.
- [ ] Reopen the score report. Compare points, penalties, and category counts to the starting screenshots.
- [ ] [README] Read the image README against your changes. Tick off every request and verify each forbidden change was skipped.

For supported categories, use the snapshot from the run that made the change. Replace the sample timestamp below.
Run from the toolkit folder in elevated PowerShell.

```powershell
Get-ChildItem .\lib\*.psm1 | ForEach-Object { Import-Module $_.FullName -Global }
Restore-CategoryState -Category Firewall -SnapshotDir 'state\20261210-120000\Firewall'
```

Use the actual category and its snapshot directory. The restore command supports `LocalPolicy`, `AuditPolicy`,
`Firewall`, `Services`, `AdminTemplates`, `CisBaseline`, `Defender`, `Accounts` (registry only), and `Features`.
Restore service running state, feature enablement, Defender preferences, and account changes by hand as needed.
Use the saved files for other categories. Check the effective settings again after policy refresh.

## 6. Penalties to avoid

- [ ] **[PAUSE] Before restarting**, get operator approval, confirm no update install is in progress,
      save forensics answers, and verify a console login is available.
- [ ] [README] Keep required services and software installed and available. Recheck the README before accepting any stop,
      uninstall, or firewall change.
- [ ] [README] Keep authorized admins in place and preserve primary and auto-logon credentials unless the README directs
      a change. Before closing a working session, prove the required login still works.
- [ ] [README] Leave BitLocker or other encryption changes alone unless the README asks. Check drive status before touching boot settings.

## 7. Useful commands

Run in Windows PowerShell. Replace example names and paths. Use the local account cmdlets on a workstation or member server.

```powershell
Get-LocalUser
Get-LocalGroupMember -Group Administrators
net user UserName
net localgroup
Get-Service | Where-Object Status -eq Running | Sort-Object DisplayName
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
Get-Process -Id 1234
Get-ScheduledTask | Select-Object TaskPath, TaskName, State
Get-SmbShare
Get-SmbShareAccess -Name ShareName
icacls 'C:\Share'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4726,4732,4781} |
    Format-List TimeCreated, Message
secedit /export /cfg "$env:TEMP\sec.inf"
gpresult /h "$env:TEMP\gp.html"
auditpol /get /category:*
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Evidence\sample.txt'
```
