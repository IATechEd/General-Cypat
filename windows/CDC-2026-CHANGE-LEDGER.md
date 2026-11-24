# C3 2026 change ledger

Times are exact only when supported by operator records. Use VM-local time with
timezone or a UTC timestamp. The Nov 19 screenshot time is an observation, not
the execution time. Keep screenshots and credentials in their approved stores.

| Host and change | Time and action | Before → after evidence | Undo and affected service or user |
|---|---|---|---|
| Arch operator desktop, Blue VPN split profile | Exact time unrecorded. Imported a separate NetworkManager VPN profile, removed the OpenVPN default route redirect and configured routes for the five known hosts. | Original profile requested a default-route redirect. Blue VPN activation and tunnel routing to .10 and .50 verified. WARP coexistence remains unverified. | Disconnect this profile or switch to the original authorized profile. Affects operator VPN/RDP access. |
| AD .10, AD-001 privileged group cleanup | Exact time unrecorded. Operator removed Domain Users from Domain Admins in AD Users and Computers. | Domain Users nested in Domain Admins → fresh query showed it absent. | Re-adding the group would restore broad admin rights. For an affected workflow, fix the specific permission instead. Required admin logon and fresh staff/customer workflows still need validation. |
| AD .10, AD-002 roster provisioning | Exact time unrecorded. Created the missing Warehouse Manager in AD Users and Computers and added membership in the existing singular Warehouse Manager group. | Account absent → enabled, unlocked, role membership verified. Full UPN and shortened legacy login verified. | Remove the role grant or disable the new account if required and record why. Affects that manager's RDP, WWW, FILES and SQL workflows. End-to-end validation is pending. |
| AD .10, Windows Update service | Exact time unrecorded. Set-Service wuauserv -StartupType Manual; Start-Service wuauserv. | Disabled/stopped with 0x80070422 → Manual/running verified. KB5062799 and KB4103720 observed downloading. Setup Event 1 on Nov 19, 2026 at 8:38:02 PM VM-local time shows KB4103720 installation initiated (current Absent, target Installed). Update History shows KB5062799 and KB890830 installed on Nov 19, 2026. KB4103720 shows an earlier failure and a later successful installation on Nov 19, 2026. Post-update screenshots verify Server 2016 build 14393.2273 and passing Connectivity, Advertising and basic DNS checks. | Restore prior service setting only if needed after servicing is idle. Affects AD/DNS and dependent services if maintenance requires a restart. Next package, final build and post-update health pending. |
| AD .10, SMBv1 server protocol | Exact time unrecorded. Set-SmbServerConfiguration -EnableSMB1Protocol $false. | SMBv1 True and SMBv2 True → False and True verified on host ad. Local pre-change NETLOGON negotiated 3.1.1. SYSVOL and NETLOGON remain published after. | Prior SMBv1 setting was True. Use a time-bounded comparison only if there is evidence of a negotiation issue with verified credentials or an urgent required workflow to recover. Return to False after the test unless a verified dependency requires an approved short-term exception. Affects SYSVOL/NETLOGON, Group Policy and logon scripts. |
| RDP .50, IT role access setup | Exact time unrecorded. Added the existing TEAM1 IT Administrator role to local Administrators through Computer Management. | Before and after PowerShell queries verify the grant and retention of TEAM1 Domain Admins. Fresh IT logon and elevation pending. | Remove only the added IT role from local Administrators if rollback is needed. Affects the rostered IT administrators on .50. |

| RDP .50, staff logon setup | Exact time and method unrecorded. Operator reports adding the staff role groups to Remote Desktop Users. | CEO RDP logon verified. Saved group listing and warehouse role logons remain unverified. | If rollback is needed, remove only the specific new grant from Remote Desktop Users. Affects CEO and warehouse desktop access and their workflows on .50. |

## Operator documentation pending verification

The machine tables report Sysmon and Wazuh added on AD .10 and RDP .50,
removal of cdc from Domain Admins on AD, and removal of backup_admin on
RDP. Monitoring service health and event receipt, exact account-removal
method on RDP, and fresh Domain Admins membership evidence are open. The
AD privileged-group follow-up belongs to the teammate who owns cdc review.

## RDP-to-FILES validation

The CEO session on RDP .50 listed the root of
`\\files.team1.isucdc.com\Shared` in PowerShell and opened it in Explorer.
FILES .20 shows the share backed by its local `S:\` volume. The earlier CEO
check showed no mapped `S:` on RDP. The operator reports creating, editing,
and removing a test file as the CEO from RDP .50. A named IT user also
listed the share root in a regular RDP .50 session. The IT session had no
S: network mapping before the domain link. The S Drive targeting editor
showed RDP AND (IT Administrator OR CEO). The enabled link at
team1.isucdc.com is confirmed. The named IT session now shows S: pointing
to the expected share with status OK. The CEO initially returned 2250 and
a forced user-policy refresh failed. The latest CEO screenshot shows S:
connected to the expected share with status OK. The cause of the earlier
failure, automatic mapping at a fresh CEO sign-in and full IT share
permissions remain unverified. No share permissions change was reported.

## FILES-to-AD validation

FILES .20 passed the secure-channel check, resolved AD to 64.39.3.10, and
reached TCP 445. AD confirmed SYSVOL and NETLOGON were still published.
An unqualified net use attempt returned error 86. A later net use to
SYSVOL using an explicitly qualified TEAM1 Warehouse Manager account
completed successfully while SMBv1 was disabled. Exact time unrecorded.
A subsequent SYSVOL directory listing from that session showed the domain
folder. NETLOGON also returned without an error and listed no files.
Both share connections showed SMB 3.1.1 in Get-SmbConnection. FILES-to-AD
share validation passed after disabling SMBv1. No rollback was needed.

For each next change, capture host, timestamp/timezone and owner, rule or
scenario requirement, exact action, before and after, undo, and the scored and
Green Team workflow tests. Verify one change at a time. Password changes
remain deferred. The cdc account review belongs to a teammate. GPO edits,
Spooler changes, role renames and DC2 have not been verified as applied.
