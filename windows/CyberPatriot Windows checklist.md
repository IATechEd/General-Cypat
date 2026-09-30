# Windows Hardening Checklist (CyberPatriot)

## Methodology / Overview

1. Read the scenario docs and get an understanding of what you are working with so you can base next steps on whatever features are implemented.
2. Answer forensic questions (if stuck, bounce ideas with peers).
3. **Be sure** to take _pictures_ of each image, scored vulns, and categories, and make notes of the _before_ states.
4. Take note of what is being done throughout to create a mental map of what is going on.
5. Build a repeatable checklist and get comfortable navigating and understanding Windows internals.
6. Be wary of pacing throughout the image to be realistic for each competition round.

Shifting over from Linux (more CLI heavy) to Windows (more GUI heavy) — know how to navigate around. Windows 11 and Windows Server will differ.

---

## Checklist 

### Basic To Do (Quick Overview)

> Use the search feature to find what you are looking for most things here are recommendations.
> 
> This checklist is based on the cisecurity.org windows 10 hardening guide and based on own  
> research. Use the `find(Ctrl + F)` feature to find what the catagory you are looking for.
> 
> The checklist here is mostly recommendations for security measures 


1. Forensics Questions
2. Verify Users/Groups (Computer Management)
    - Disable guest account
    - Disable Administrator account
    - Rename Admin and Guest accounts
3. Verify only allowed Administrators are Admin
4. Ensure all users have passwords, and that those passwords are secure
5. **Local Security Policy:**
    - Minimum password length: 12
    - Maximum password age: 90
    - Minimum password age: 1
    - Password must meet complexity: Yes
    - Store passwords using reversible encryption: No
    - Enforce password history: 5
6. **Account Lockout Policy:**
    - Lockout threshold: 10
    - Accounts meet complexity requirements: Yes
7. Remove unwanted apps/malware and remove prohibited files (music, pictures, videos, etc.)
8. Run Microsoft Defender scan
    - Check each UAC and set to max on the slider
9. Turn on built-in firewall / set User Account Control sensitivity to high
10. Update all apps
11. Start Windows Update (don't restart until later; ensure automatic updates are on)
12. Look through file system for malicious content
13. Group Policy Editor
14. Services
15. Go through Local Security Policy > Advanced Audit Policy > System Audit Policies
16. Always display file type extensions
17. Enable Mandatory ASLR and Bottom-Up ASLR (helps detect where malicious applications come from)
18. Enable ASRs: `Set-MpPreference -AttackSurfaceReductionRules_Ids $ASRRules.Keys -AttackSurfaceReductionRules_Actions $ASRRules.Values`

#### Helpful Locations/Commands

- Secure users: Computer Management > Local Users and Groups
- `Windows key + R`
- Activate firewalls: Windows Security > Firewall & Network
- `Windows key + R`, type `secpol.msc`, Enter — opens Local Security Policy
- Group Policy Editor: `gpedit.msc`
- Common Windows event IDs for log checking: 4672, 4742, 4662, 4624
- `sethc.exe` is the Sticky Keys file

#### Requirements

- Set max password age to 90
- Set min password age to 1
- Remember 5 passwords
- Minimum characters: 12
- Password must meet complexity requirements
- Lockout threshold: 10
- Lockout duration: 30
- Reset lockout counter after: 30

---

## Hardening Guide

### Account Policy

**Password Policy:**

- Enforce password history: 24 passwords
- Maximum password age: 30
- Minimum password age: 3
- Minimum password length: 12
- Password complexity: Enabled
- Relax minimum password length limits: Enabled
- Store passwords with reversible encryption: Disabled

**Account Lockout Policy:**

- Lockout duration: 30 minutes
- Lockout threshold: 3
- Allow admin lockout: Enabled
- Reset account lockout: 30 minutes

### Local Policies

**Audit Policy:** _(left blank in benchmark)_

**User Rights Assignment:**

- Access Credential Manager as a trusted caller: `No One`
- Access this computer from the network: `Administrators, Remote Desktop Users`
- Act as part of the operating system: `No One`
- Adjust memory quotas for a process: `Administrators, LOCAL SERVICE, NETWORK SERVICE`
- Allow log on locally: `Administrators, Users`
- Allow log on through Remote Desktop Services: `Administrators, Remote Desktop Users`

**Users:**

- Back up files and directories: `Administrators`
- Change the system time: `Administrators, LOCAL SERVICE`
- Change the time zone: `Administrators, LOCAL SERVICE, Users`
- Create a pagefile: `Administrators`
- Create a token object: `No One`
- Create global objects: `Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE`
- Create permanent shared objects: `No One`
- Deny access to this computer from the network — include: `Guests, Local account`
- Deny log on as a batch job — include: `Guests`
- Deny log on as a service — include: `Guests`
- Enable computer and user accounts to be trusted for delegation: `No One`
- Force shutdown from a remote system: `Administrators`
- Load and unload device drivers: `Administrators`
- Log on as a batch job: `Administrators`
- Configure "Log on as a service"
- Manage auditing and security log: `Administrators`
- Modify firmware environment values: `Administrators`
- Shut down the system: `Administrators, Users`

### Security Options

**Accounts:**

- Guest account status: `Disabled`
- Limit local account use of blank passwords to console logon only: `Enabled`
- Configure "Rename administrator account"
- Configure "Rename guest account"

**Audit:**

- Force audit policy subcategory settings to override audit policy category settings: `Enabled`
- Shut down system immediately if unable to log security audits: `Disabled`

**Devices:**

- Allowed to format and eject removable media: `Administrators and Interactive Users`
- Prevent users from installing printer drivers: `Enabled`

**Interactive Logon:**

- Do not require CTRL+ALT+DEL: `Disabled`
- Don't display last signed-in: `Enabled`
- Machine account lockout threshold: `10 or fewer invalid logon attempts, but not 0`
- Machine inactivity limit: `900 or fewer seconds, but not 0`
- Prompt user to change password before expiration: `between 5 and 14 days`

**Microsoft Network:**

- Digitally sign communications (always): `Enabled`
- Digitally sign communications (if server agrees): `Enabled`
- Send unencrypted password to third-party SMB servers: `Disabled`

**Network Access:**

- Allow anonymous SID/Name translation: `Disabled`
- Do not allow anonymous enumeration of SAM accounts: `Enabled`
- Do not allow anonymous enumeration of SAM accounts and shares: `Enabled`
- Do not allow storage of passwords and credentials for network authentication: `Enabled`
- Let Everyone permissions apply to anonymous users: `Disabled`
- Named Pipes that can be accessed anonymously: `None`
- Restrict anonymous access to Named Pipes and Shares: `Enabled`
- Restrict clients allowed to make remote calls to SAM: `Administrators: Remote Access: Allow`
- Shares that can be accessed anonymously: `None`
- Sharing and security model for local accounts: `Classic - local users authenticate as themselves`

**Network Security:**

- Allow Local System to use computer identity for NTLM: `Enabled`
- Allow LocalSystem NULL session fallback: `Disabled`
- Allow PKU2U authentication requests to use online identities: `Disabled`
- Force logoff when logon hours expire: `Enabled`

**System Cryptography:**

- Force strong key protection for user keys stored on the computer: `User is prompted when the key is first used` or higher

**System Objects:**

- Require case insensitivity for non-Windows subsystems: `Enabled`
- Strengthen default permissions of internal system objects (e.g. Symbolic Links): `Enabled`

**User Account Control:**

- Admin Approval Mode for the built-in Administrator account: `Enabled`
- Behavior of the elevation prompt for administrators in Admin Approval Mode: `Prompt for consent on the secure desktop` or higher
- Behavior of the elevation prompt for standard users: `Automatically deny elevation requests`
- Detect application installations and prompt for elevation: `Enabled`
- Only elevate UIAccess applications that are installed in secure locations: `Enabled`
- Run all administrators in Admin Approval Mode: `Enabled`
- Switch to the secure desktop when prompting for elevation: `Enabled`
- Virtualize file and registry write failures to per-user locations: `Enabled`

### System Services

Set to `Disabled`:

- Bluetooth Audio Gateway Service (BTAGService)
- IIS Admin Service (IISADMIN)
- Internet Connection Sharing (ICS) (SharedAccess)
- Microsoft FTP Service (FTPSVC)
- Microsoft iSCSI Initiator Service (MSiSCSI)
- OpenSSH SSH Server (sshd)
- Print Spooler (Spooler)
- Problem Reports and Solutions Control Panel Support (wercplsupport)
- Remote Access Auto Connection Manager (RasAuto)
- Remote Desktop Configuration (SessionEnv)
- Simple TCP/IP Services (simptcp)
- SNMP Service (SNMP)
- Windows Media Player Network Sharing Service (WMPNetworkSvc)

### Windows Defender Firewall with Advanced Security

**Domain Profile:**

- Firewall state: `On`
- Inbound connections: `Block (default)`
- Outbound connections: `Allow (default)`
- Settings: Display a notification: `No`
- Logging: Name: `%SystemRoot%\System32\logfiles\firewall\domainfw.log`
- Logging: Size limit (KB): `16,384 KB or greater`
- Logging: Log dropped packets: `Yes`
- Logging: Log successful connections: `Yes`

**Private Profile:**

- Firewall state: `On (recommended)`
- Inbound connections: `Block (default)`
- Outbound connections: `Allow (default)`
- Settings: Display a notification: `No`
- Logging: Name: `%SystemRoot%\System32\logfiles\firewall\privatefw.log`
- Logging: Size limit (KB): `16,384 KB or greater`
- Logging: Log dropped packets: `Yes`
- Logging: Log successful connections: `Yes`

**Public Profile:**

- Firewall state: `On (recommended)`
- Inbound connections: `Block (default)`
- Outbound connections: `Allow (default)`
- Settings: Display a notification: `No`
- Settings: Apply local firewall rules: `No`
- Settings: Apply local connection security rules: `No`
- Logging: Name: `%SystemRoot%\System32\logfiles\firewall\publicfw.log`
- Logging: Size limit (KB): `16,384 KB or greater`
- Logging: Log dropped packets: `Yes`
- Logging: Log successful connections: `Yes`

### Advanced Audit Policy

**Account Logon:**

- Audit Credential Validation: `Success and Failure`

**Account Management:**

- Audit Application Group Management: `Success and Failure`
- Audit Security Group Management — include: `Success`
- Audit User Account Management: `Success and Failure`

**Detailed Tracking:**

- Audit PNP Activity — include: `Success`
- Audit Process Creation — include: `Success`

**Logon/Logoff:**

- Audit Account Lockout — include: `Failure`
- Audit Group Membership — include: `Success`
- Audit Logoff — include: `Success`
- Audit Logon: `Success and Failure`
- Audit Other Logon/Logoff Events: `Success and Failure`
- Audit Special Logon — include: `Success`

**Object Access:**

- Audit Detailed File Share — include: `Failure`
- Audit File Share: `Success and Failure`
- Audit Other Object Access Events: `Success and Failure`
- Audit Removable Storage: `Success and Failure`

**Policy Change:**

- Audit Audit Policy Change — include: `Success`
- Audit Authentication Policy Change — include: `Success`
- Audit Authorization Policy Change — include: `Success`
- Audit MPSSVC Rule-Level Policy Change: `Success and Failure`
- Audit Other Policy Change Events — include: `Failure`

**Privilege Use:**

- Audit Sensitive Privilege Use: `Success and Failure`

**System:**

- Audit IPsec Driver: `Success and Failure`
- Audit Other System Events: `Success and Failure`
- Audit Security State Change — include: `Success`
- Audit Security System Extension — include: `Success`
- Audit System Integrity: `Success and Failure`

---

## Administrative Templates

### Control Panel

**Personalization:**

- Prevent enabling lock screen camera: `Enabled`
- Prevent enabling lock screen slide show: `Enabled`

**LAPS:**

- Do not allow password expiration time longer than required by policy: `Enabled`
- Enable Local Admin Password Management: `Enabled`
- Password Settings: Password Complexity: `Enabled: Large letters + small letters + numbers + special characters`
- Password Settings: Password Length: `Enabled: 15 or more`
- Password Settings: Password Age (Days): `Enabled: 30 or fewer`

**MS Security Guide:**

- Apply UAC restrictions to local accounts on network logons: `Enabled`
- Configure RPC packet level privacy setting for incoming connections: `Enabled`
- Configure SMB v1 client driver: `Enabled: Disable driver (recommended)`
- Configure SMB v1 server: `Disabled`
- Enable Structured Exception Handling Overwrite Protection (SEHOP): `Enabled`
- LSA Protection: `Enabled`
- NetBT NodeType configuration: `Enabled: P-node (recommended)`
- WDigest Authentication: `Disabled`

**MSS (Legacy):**

- (AutoAdminLogon) Enable Automatic Logon (not recommended): `Disabled`
- (DisableIPSourceRouting) IP source routing protection level: `Enabled: Highest protection, source routing is completely disabled`
- (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses: `Disabled`
- (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted: `Enabled: 3`
- (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning: `Enabled: 90% or less`

### Network

**DNS Client:**

- Configure NetBIOS settings: `Enabled: Disable NetBIOS name resolution on public networks`
- Turn off multicast name resolution: `Enabled`

**Lanman Workstation:**

- Enable insecure guest logons: `Disabled`

**Link-Layer Topology Discovery:**

- Turn on Mapper I/O (LLTDIO) driver: `Disabled`
- Turn on Responder (RSPNDR) driver: `Disabled`

**Microsoft Peer-to-Peer Networking Services:**

- Turn off Microsoft Peer-to-Peer Networking Services: `Enabled`

**Network Connections:**

- Prohibit installation and configuration of Network Bridge on your DNS domain network: `Enabled`
- Prohibit use of Internet Connection Sharing on your DNS domain network: `Enabled`
- Require domain users to elevate when setting a network's location: `Enabled`

**Network Provider:**

- Hardened UNC Paths: `Enabled, with "Require Mutual Authentication" and "Require Integrity" set for all NETLOGON and SYSVOL shares`

**Windows Connect Now:**

- Configuration of wireless settings using Windows Connect Now: `Disabled`
- Prohibit access of the Windows Connect Now wizards: `Enabled`

**Windows Connection Manager:**

- Minimize the number of simultaneous connections to the Internet or a Windows Domain: `Enabled: 3 = Prevent Wi-Fi when on Ethernet`
- Prohibit connection to non-domain networks when connected to domain authenticated network: `Enabled`

### Printers

- Allow Print Spooler to accept client connections: `Disabled`
- Configure Redirection Guard: `Enabled: Redirection Guard Enabled`
- Configure RPC connection settings — Protocol to use for outgoing RPC connections: `Enabled: RPC over TCP`
- Configure RPC connection settings — Use authentication for outgoing RPC connections: `Enabled: Default`
- Configure RPC listener settings — Protocols to allow for incoming RPC connections: `Enabled: RPC over TCP`
- Configure RPC over TCP port: `Enabled: 0`

### System

**Audit Process Creation:**

- Include command line in process creation events: `Enabled`

**Credentials Delegation:**

- Encryption Oracle Remediation: `Enabled: Force Updated Clients`
- Remote host allows delegation of non-exportable credentials: `Enabled`

**Device Guard:**

- Turn On Virtualization Based Security: `Enabled`
- Select Platform Security Level: `Secure Boot` or higher
- Virtualization Based Protection of Code Integrity: `Enabled with UEFI lock`
- Require UEFI Memory Attributes Table: `True (checked)`
- Credential Guard Configuration: `Enabled with UEFI lock`
- Secure Launch Configuration: `Enabled`

**Early Launch Anti-Malware:**

- Boot-Start Driver Initialization Policy: `Enabled: Good, unknown and bad but critical`

**Group Policy:**

- Configure registry policy processing — Do not apply during periodic background processing: `Enabled: FALSE`
- Configure registry policy processing — Process even if the Group Policy objects have not changed: `Enabled: TRUE`
- Continue experiences on this device: `Disabled`
- Turn off background refresh of Group Policy: `Disabled`

**Kerberos:**

- Support device authentication using certificate: `Enabled: Automatic`

**Kernel DMA Protection:**

- Enumeration policy for external devices incompatible with Kernel DMA Protection: `Enabled: Block All`

**Local Security Authority:**

- Allow Custom SSPs and APs to be loaded into LSASS: `Disabled`
- Configures LSASS to run as a protected process: `Enabled: Enabled with UEFI Lock`

**Locale Services:**

- Disallow copying of user input methods to the system account for sign-in: `Enabled`

**Logon:**

- Block user from showing account details on sign-in: `Enabled`
- Do not display network selection UI: `Enabled`
- Do not enumerate connected users on domain-joined computers: `Enabled`
- Enumerate local users on domain-joined computers: `Disabled`
- Turn off app notifications on the lock screen: `Enabled`
- Turn off picture password sign-in: `Enabled`
- Turn on convenience PIN sign-in: `Disabled`

**OS Policies:**

- Allow Clipboard synchronization across devices: `Disabled`

**Remote Assistance:**

- Configure Offer Remote Assistance: `Disabled`
- Configure Solicited Remote Assistance: `Disabled`

**User Profiles:**

- Turn off the advertising ID: `Enabled`

### Windows Components

**App Package Deployment:**

- Allow a Windows app to share application data between users: `Disabled`
- Prevent non-admin users from installing packaged Windows apps: `Enabled`

**App Runtime:**

- Allow Microsoft accounts to be optional: `Enabled`

**AutoPlay Policies:**

- Disallow Autoplay for non-volume devices: `Enabled`
- Set the default behavior for AutoRun: `Enabled: Do not execute any autorun commands`
- Turn off Autoplay: `Enabled: All drives`

**Credential User Interface:**

- Do not display the password reveal button: `Enabled`
- Enumerate administrator accounts on elevation: `Disabled`
- Prevent the use of security questions for local accounts: `Enabled`

**File Explorer:**

- Turn off Data Execution Prevention for Explorer: `Disabled`
- Turn off heap termination on corruption: `Disabled`
- Turn off shell protocol protected mode: `Disabled`

**Notice:** _Not all settings were included._

---

## Lessons from practice-image answer keys

Collected from the Windows 10/11 and Server 2019/2022 walkthroughs and
answer keys on https://titanturtles.org/practiceimages (Cincinnati Zoo,
Aperture Science, Santa's Workshop, My Little Pony, Princeton-Plainsboro,
King Arthur's Castle, Mushroom Kingdom, Sunrise Foundation, Baldi's Basics,
Dead by Daylight, ETHS Policy Violations). Most of these are automated or
reported by the scripts in this folder; this is the manual view.

**How items are scored (Aeacus configs)**
- Policies are scored by *state*, not absence: "Turn off real-time
  protection: **Disabled**" means the value is set to 0. Deleting it
  ("Not configured") scores nothing.
- Legacy audit categories ("Audit Logon Events", "Audit Privilege Use") only
  read Success/Failure when *every* subcategory is on:
  `auditpol /set /category:* /success:enable /failure:enable`.
- Check the **local Group Policy** file too (`gpedit.msc`, or
  `C:\Windows\System32\GroupPolicy\Machine\Registry.pol`): images plant
  values there, and a registry-only fix is reverted on the next
  `gpupdate`/reboot.
- On domain controllers, set account policy and user rights in `gpmc.msc`
  (Default Domain / Default Domain Controllers Policy). Local secpol is
  overridden.

**Frequently scored items**
- Services planted as *Disabled*: Windows Update (set **Automatic**),
  EventLog, Dhcp, Server (LanmanServer), Windows Firewall, Defender.
- Exploit protection → System settings → **DEP on** (separate from `bcdedit nx`).
- User rights with a *named user* in them (Act as part of the OS, Log on as
  a service, Replace a process level token → Everyone): remove the user.
- Defender: planted exclusions, ASR exclusions, passive mode
  (`ForceDefenderPassiveMode`), severe threat action set to Allow, hidden
  Windows Security pages (UILockdown).
- Backdoors: scheduled tasks or Run keys launching a `.bat`/`.vbs`/`.ps1`
  from AppData. Delete the task *and* the payload folder (e.g. `.jar` +
  bundled JRE), and kill the running process first.
- Accessibility backdoors (sethc/utilman IFEO debugger, or swapped binaries → `sfc /scannow`).
- Unquoted service paths; services hidden via SDDL; malicious AMSI/SIP
  providers; `ServerLevelPluginDll` on DNS servers; WER `Hangs\Debugger`.
- Remove PowerShell 2.0, SMBv1, the Telnet client; enable Windows RE.
- Application settings: FileZilla minimum TLS 1.3, `sshd_config`
  (PermitEmptyPasswords no, PasswordAuthentication/rules per README),
  Firefox prefs.
- Accounts: README roster (unauthorized users, wrong admins, missing
  users, disabled authorized users), **change weak passwords** of every
  other user, "password never expires" cleared, custom groups (e.g. a user
  "trapped" in a group the README mentions).

**Forensic-question techniques that recur**
- Account renames: Security log event **4781** (old → new name). Start the
  EventLog service first if it's planted as disabled.
- Hidden text: user descriptions, service descriptions (plain text on a
  Windows service), deep folder trees (count with `robocopy <dir> NUL /L /S /B`
  to get past deny ACLs).
- Encodings: base64, rail fence (hint: "N fences"), XOR with a known
  plaintext fragment, binary/QR, polyglot files (rename `.pdf` → `.zip`).
- Tools: Everything (voidtools), Autoruns, Process Explorer/Procmon,
  `Get-SmbShare`, `Get-Acl`/SDDL, MSI install events (`MsiInstaller` in the
  Application log).

