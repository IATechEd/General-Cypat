@{
	# Fill this in from the scenario README/scoring page BEFORE running
	# main.ps1 - this is what stops the script from guessing on anything
	# that's specific to this image and could cost points if touched wrong.
	#
	# Authorized-user/admin detection is NOT configured here on purpose -
	# scripts\accounts\UserAudit.ps1 finds and reads the README on the
	# Desktop directly instead, so there's nothing to transcribe by hand.

	# Service Name values (not display names) that must NEVER be stopped or
	# disabled, e.g. a scenario's required web/database/game server.
	# Check with: Get-Service | Select-Object Name, DisplayName
	CriticalServices  = @()

	# Set $true only if the scenario explicitly requires Remote Desktop to
	# stay reachable. Leave $false (the common case) to have RDP denied.
	RdpRequired       = $false

	# Used only when RdpRequired is $true - these users get added to the
	# local Remote Desktop Users group instead of leaving RDP wide open.
	RdpAllowedUsers   = @()
}
