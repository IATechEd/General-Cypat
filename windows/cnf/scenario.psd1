@{
	# Scenario settings: fill in from the README BEFORE running main.ps1.
	# Only five settings, all optional. When the README file is readable
	# on the machine, critical services, "you" and "do not update" are also
	# picked up from it automatically; this file is the backup for READMEs
	# that only open in a browser/scoring app, and the place to add anything
	# the README parser missed. Listing extra things here only ever makes
	# the scripts MORE careful.
	#
	# Users/admins are NOT set here: the scripts read them from the README
	# and only ever ask before changing accounts.
	#
	# Syntax: strings in single quotes, lists as @('a', 'b'), $true/$false.
	# main.ps1 stops (and asks) if this file has a syntax error or a
	# service name that doesn't exist, so a typo can't silently drop
	# protection.

	# Services the README calls critical/required. Use the service NAME
	# (display names are converted). Find names with:
	#     Get-Service | Sort-Object DisplayName | Format-Table Name, DisplayName
	# Common ones:
	#     IIS web: 'W3SVC', 'WAS'    IIS FTP: 'FTPSVC'    File sharing: 'LanmanServer'
	#     DNS: 'DNS'    AD DS: 'NTDS'    DHCP: 'DHCPServer'    OpenSSH: 'sshd'
	#     RDP: 'TermService'    SQL Server: 'MSSQLSERVER' or 'MSSQL$<INSTANCE>'
	#     MySQL: 'MySQL80'    Apache: 'Apache2.4'    FileZilla Server: 'filezilla-server'
	# Example: CriticalServices = @('W3SVC', 'WAS', 'LanmanServer')
	CriticalServices  = @()

	# $true only if the README says Remote Desktop must stay available.
	# $true  -> RDP stays on, its firewall rules are enabled, the users below
	#           are added to Remote Desktop Users.
	# $false -> RDP is turned off (you're asked first if you are on RDP right
	#           now or the README mentions Remote Desktop).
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
