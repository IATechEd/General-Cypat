@{
	# Scenario settings: fill in from the README BEFORE running main.ps1.
	# Only five settings, all optional. The README is read for USERS only
	# (administrators, authorized users, "you"); everything else the README
	# says (critical services, RDP, updates) must be entered HERE by hand.
	# Listing extra things here only ever makes the scripts MORE careful.
	#
	# Users/admins are NOT set here: the scripts read them from the README
	# and only ever ask before changing accounts.
	#
	# Syntax: strings in single quotes, lists as @('a', 'b'), $true/$false.
	# main.ps1 stops (and asks) if this file has a syntax error or a
	# service name that doesn't exist, so a typo can't silently drop
	# protection.

	# NOTE: when you run main.ps1 interactively it also asks which detected roles the
	# README requires and protects them plus their dependencies for that run, so you
	# usually don't need this list. It is the fallback for -Unattended runs and for
	# anything the picker doesn't offer.
	# Services the README calls critical/required. Use the service NAME
	# (display names are converted). Find names with:
	#     Get-Service | Sort-Object DisplayName | Format-Table Name, DisplayName
	# Don't remember the name? Search by any word from the README or the
	# service's display name (prints Name, DisplayName, Status):
	#     Get-Service | Where-Object { $_.DisplayName -match 'web|world wide' -or $_.Name -match 'w3' } | Format-Table Name, DisplayName, Status
	# or, quicker, see what is actually installed and running:
	#     Get-Service | Where-Object Status -eq Running | Sort-Object DisplayName | Format-Table Name, DisplayName
	# README wording -> service name:
	#     'IIS (Web Server)' -> W3SVC, WAS, AppHostSvc (add WMSVC if remote IIS
	#         management is installed, FTPSVC for FTP)
	#     'SMB File Share' -> LanmanServer
	#     'Remote Desktop (RDP)' -> TermService (also set RdpRequired)
	#     'FTP' -> FTPSVC (IIS) or filezilla-server    'DNS' -> DNS    'DHCP' -> DHCPServer
	#     'Active Directory' -> NTDS, plus DNS and Netlogon
	# Common ones:
	#     IIS web: 'W3SVC', 'WAS', 'AppHostSvc'    IIS FTP: 'FTPSVC'    File sharing: 'LanmanServer'
	#     DNS: 'DNS'    AD DS: 'NTDS'    DHCP: 'DHCPServer'    OpenSSH: 'sshd'
	#     RDP: 'TermService'    SQL Server: 'MSSQLSERVER' or 'MSSQL$<INSTANCE>'
	#     MySQL: 'MySQL80'    Apache: 'Apache2.4'    FileZilla Server: 'filezilla-server'
	# Example: CriticalServices = @('W3SVC', 'WAS', 'AppHostSvc', 'LanmanServer')
	CriticalServices  = @()

	# $true only if the README says Remote Desktop must stay available.
	# $true  -> RDP stays on, its firewall rules are enabled, the users below
	#           are added to Remote Desktop Users.
	# $false -> RDP is not kept on by the script; you're asked before RDP is
	#           denied, and warned if you are on RDP right now.
	RdpRequired       = $false

	# With RdpRequired = $true: existing users who need RDP. Unqualified
	# names are local; qualify domain users as DOMAIN\user or user@domain.
	# Existing group members are not removed. Example: @('jdoe', 'DOMAIN\asmith')
	RdpAllowedUsers   = @()

	# Password for accounts the Accounts category creates or resets (it asks
	# first). Never applied
	# to you. Needs 14+ characters with upper, lower, digit and symbol.
	# Required for account creation and password resets; use 14+ characters
	# with uppercase, lowercase, a digit, and a symbol.
	DefaultPassword   = 'CyberSecure1!2026'

	# $true if the README says not to update the machine: skips Windows
	# Update settings, app updates and update checks.
	NoUpdates         = $false
}
