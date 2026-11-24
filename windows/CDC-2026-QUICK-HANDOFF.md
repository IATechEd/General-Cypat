# Team 1 C3 2026 quick handoff

Use the [scenario reference](CDC-2026-REFERENCE.md) for service checks and
official links. Scenario revision 1.2.0, printed page 7, requires DC2 and
retention of the supplied DC.

| Host | IP | Role and next check |
|---|---|---|
| AD | 64.39.3.10 | Original DC and DNS. Verify installed KBs, build, AD/DNS and IScorE. Confirm recovery and plan DC2. |
| FILES | 64.39.3.20 | Business SMB and BossesLogs. Domain trust and AD share access passed. Verify separate business disk, share and NTFS rights. |
| DB | 64.39.3.30 | SQL and Boss's logs. Verify storefront connectivity, IT and manager SSMS access, and both logging thresholds. |
| WWW | 64.39.3.40 | IIS storefront and warehouse app. Review required role and order ownership rules. |
| RDP | 64.39.3.50 | Staff desktops and IT tools. Existing manager denied remote logon. Verify effective rights and concurrent sessions. |
| DC2 | Unassigned | Required additional DC in team1.isucdc.com. Confirm VM and address, then verify replication, DNS and client use. |

## Changes

See the [full ledger](CDC-2026-CHANGE-LEDGER.md) for actions and undo.
Exact change times are unrecorded unless supplied separately.

| Host | Change and evidence |
|---|---|
| Arch | Blue VPN split profile routes to AD and RDP verified. WARP coexistence pending. |
| AD | Removed Domain Users from Domain Admins. Fresh membership query verified. |
| AD | Provisioned missing Warehouse Manager. Account and membership verified. Business workflows pending. |
| AD | Set Windows Update service to Manual and started it. KB5062799, KB890830 and KB4103720 installed per Update History. Build 14393.2273 verified. Advertising and basic DNS passed. IScorE and next package pending. |
| AD | Disabled SMBv1 server protocol. SMBv2/v3 retained. FILES opened both SYSVOL and NETLOGON using TEAM1 and SMB 3.1.1. |

## Open items

Patch verification and supported AD recovery first. Certificate Authority
location, exact scenario role group names, remaining member-server trust
checks and DC2 are open. Keep the cdc review with its teammate and password
changes paused. Use official roster and event instructions. For high-risk
proposals, supply the requested ADVISOR CHECK before the change.

Working log format: **host | time/timezone | owner | reason | before |
exact action | after | undo | service and user tests | evidence**.
Keep credentials and raw evidence in restricted storage.
