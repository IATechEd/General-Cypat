# C3 2026 Windows competition reference

Updated 2026-11-19. Source of requirements: organizer’s C3 2026 Scenario, revision 1.2.0. The General Study Guide for ISU is a generic defensive checklist. Use the official Users document, MUST CHANGE, and Green/White Team instructions for event-specific details. The scenario takes precedence over conflicting supplementary documents.

## Systems and acceptance checks

| Host | Address / VM | Required behavior |
|---|---|---|
| AD | `64.39.3.10` / 110 | Server 2016, existing domain controller and initial DNS server. Keep existing customers and required administrative powers. LDAP 389 or LDAPS 636 with White Team notification, plus enterprise admin RDP 3389. Verify controller discovery, DNS, a fresh staff login and an existing customer login. |
| FILES | `64.39.3.20` / 194 | Server 2016, SMB 139 and 445 and required admin RDP 3389. Shared `S:` storage is on a separate disk. CEO read/write, IT and Warehouse Managers full share access, and Warehouse Managers can access `BossesLogs`. Test effective share and NTFS permissions. |
| DB | `64.39.3.30` / 239 | Server 2016, SQL Server 1433 and IT admin RDP 3389. IT has full SQL administration in SSMS, Warehouse Managers can read/write records in SSMS, and WWW uses this database. Verify Boss’s HTML logging program handles reviews below 3 stars and stock below 1. |
| WWW | `64.39.3.40` / 219 | Server 2019, IIS HTTP 80 at `www.team{num}.isucdc.com` and IT admin RDP 3389. Keep ASP.NET Core 6, SQL Server and existing AD customer data. The scenario identifies broken authorization. Test server-side role and order ownership checks and save a rollback copy before deployment. |
| RDP | `64.39.3.50` / 173 | Server 2016, RDP 3389 with more than two active sessions under the service rules. CEO and warehouse staff access WWW. CEO and IT receive `S:` at logon, and IT has SSMS, RSAT and full administration. Test fresh sessions with each required role. |
| DC2 | Address / VM unconfirmed | Required additional controller in the same domain. Preserve the original DC. Confirm IP allocation and install details, validate original DC health, then verify DNS and replication after deployment. `.60` is only a possible address. |

Join the listed systems to `team{num}.isucdc.com`. Verify the live domain spelling. Locate the certificate service and its dependencies. The intended workflows are staff → RDP → WWW and FILES, and WWW → AD for identity/customer data and DB for store data. Verify Boss’s actual path to its logging output and FILES. Exact service identities and paths require inspection.

## Identity and web roles

The exact AD group names are `CEO`, `IT Admin`, `Warehouse Managers`, `Warehouse Workers`, and `Customers`. The official roster supplies individual assignments and prescribed passwords. Keep existing customers, and verify user names, email addresses and role groups. Customer address fields are `streetAddress`, `postalCode`, `l`, and `st`. Record domain users once in UserInfo and use per-machine tables for verified local accounts. Record service identities separately.

Anonymous visitors can browse. Customers register, sign in, buy in-stock goods and see their own orders/status. Workers see the active queue and exact stock counts, advance orders, and cannot see shipped orders in their queue. Managers have the worker functions and can add products, adjust stock and cancel orders before processing. The CEO can see all order history. IT administrators can perform all application actions and deploy the app. Test denied actions as well as successful ones.

## Runbook and status

- Confirmed in the conversation: Blue VPN was active on Arch and routed AD traffic through `tun0`; the user reports Proxmox console access, an AD login, a completed UserInfo sheet and user updates. The precise changes and results have not been recorded here. WARP coexistence remains unverified.
- Next action: record which live AD changes were made and test the affected roles with fresh logins. Capture `dcdiag /test:Advertising`, `dcdiag /test:DNS /DnsBasic`, and timestamped IScorE status. Check a member-server sign-in, storefront login and any affected share/SQL access. Confirm recovery and back up GPOs before changing policy.
- Keep an evidence log with timestamp, owner, requirement, before state, exact change, rollback and observed tests. Passwords, VPN profiles and keys belong in restricted storage. Use official documentation instructions and clarify the study guide's ambiguous collaboration note with White Team.
- Preserve supplied OS installations and application framework. Optional network redesign can wait. Review privileged memberships, logging, and persistence without breaking required services or destroying evidence. Coordinate DNS/LDAP/GPO changes and reboots with service owners. An open session or a running service does not prove scoring or user workflows pass.
- Blue flags use their IScorE filenames and realistic permissions. Place visible flags before the attack phase: AD/DB/WWW in `C:\Windows\System32`, FILES in that folder and `S:\`, and RDP in `C:\Users\Administrator`. Submit Green and White Team documentation in IScorE before the attack phase begins. Confirm event details and submissions with the organizers.

## Official links and rules reviewed 2026-11-19

| Source | Use |
|---|---|
| [CDC Rules v6.0.0](https://docs.iseage.org/rules/latest/rules/index.html) | Rules, AI assistance, backups, account handling, and service requirements |
| [Scoring guide](https://docs.iseage.org/rules/latest/scoring/index.html) | Scoring weights, service scans, and other scoring categories |
| [Getting Started](https://docs.iseage.org/rules/latest/getting_started/index.html) and [FAQ](https://docs.iseage.org/rules/latest/faq/index.html) | Setup, DNS, proxy, and team-specific credentials |
| [IScorE](https://iscore.iseage.org/) and [submission instructions](https://docs.iseage.org/iscore/user/latest/blue/documentation.html) | Team dashboard, service status, objectives, and submissions |
| [Signup](https://signup.iseage.org/) and [Proxmox](https://pve.iseage.org/) | Team access and VMs. Use the current Proxmox guide in Blue Drive. The public remote setup guide is deprecated. |
| [ISU event calendar](https://www.cyio.iastate.edu/cyber-defense-challenges/) and [ISEAGE news](https://cdc.iseage.org/recent-news/) | Public dates and organizer announcements. Confirm phase times in IScorE. Use the organizer's current Discord link. |

- The public rules allow AI assistance for written submissions. Teams own accuracy. Keep that permission scoped to writing and check attack-phase assistance rules separately. The generic study guide's documentation note does not replace the official rules.
- Confirm password authorization with the Green or White Team leader. Preserve team-specific prescribed credentials and follow rules on credential sharing. Check any prior credential changes against this requirement.
- Backups and restores are allowed in setup. During attack, backups are allowed and only qualifying custom in-guest restores with explicit White Team permission are allowed.
- Service probes run every five minutes. The rules require at least 70% service uptime to place. Treat normal users and the scorer consistently. Attack-phase restrictions limit IP blocking to permitted automatic controls, with realistic temporary RDP login blocks documented for White Team.
- The rules require the domain NetBIOS name teamN and DNS name teamN.isucdc.com, a full RDP desktop on supported clients, and more than two sessions on the designated RDP host. Verify the original setup before changing it.
- The official Users roster, MUST CHANGE, and current Blue/Green/White Team documents remain event sources to obtain or verify. Their contents were not established from the public rules review.
