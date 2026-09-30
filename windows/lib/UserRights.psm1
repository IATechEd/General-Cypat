#
# User Rights Assignment helpers. Planning is kept separate from applying so
# the decision logic can be exercised without a Windows box.
#

$script:Sid = @{
	Everyone       = 'S-1-1-0'
	Anonymous      = 'S-1-5-7'
	Administrators = 'S-1-5-32-544'
	Guests         = 'S-1-5-32-546'
}

# Rights that should hold exactly this set no matter what software is
# installed - anything extra here is a planted backdoor, not a dependency.
$script:ExactRights = [ordered]@{
	SeTrustedCredManAccessPrivilege = @()
	SeTcbPrivilege                  = @()
	SeCreateTokenPrivilege          = @()
	SeCreatePermanentPrivilege      = @()
	SeEnableDelegationPrivilege     = @()
	SeDebugPrivilege                = @('S-1-5-32-544')
	SeLoadDriverPrivilege           = @('S-1-5-32-544')
	SeSecurityPrivilege             = @('S-1-5-32-544')
	SeSystemEnvironmentPrivilege    = @('S-1-5-32-544')
	SeTakeOwnershipPrivilege        = @('S-1-5-32-544')
	SeRemoteShutdownPrivilege       = @('S-1-5-32-544')
	SeCreatePagefilePrivilege       = @('S-1-5-32-544')
	SeBackupPrivilege               = @('S-1-5-32-544', 'S-1-5-32-551')
	SeRestorePrivilege              = @('S-1-5-32-544', 'S-1-5-32-551')
	SeMachineAccountPrivilege       = @('S-1-5-32-544')
}

# Everyone is a stock member of these two; pulling it breaks file sharing and
# basic path traversal, so it's left alone there.
$script:EveryoneAllowed = @('SeNetworkLogonRight', 'SeChangeNotifyPrivilege')

# Guests go *into* these (additive - existing members are kept).
$script:DenyRights = @(
	'SeDenyNetworkLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyBatchLogonRight',
	'SeDenyServiceLogonRight', 'SeDenyRemoteInteractiveLogonRight'
)

function Read-PrivilegeRights {
	param([Parameter(Mandatory)][string]$InfPath)
	$rights = [ordered]@{}
	$inSection = $false
	foreach ($line in Get-Content -Path $InfPath) {
		if ($line -match '^\s*\[(.+)\]\s*$') { $inSection = $Matches[1] -eq 'Privilege Rights'; continue }
		if ($inSection -and $line -match '^\s*(\w+)\s*=\s*(.*)$') {
			$rights[$Matches[1]] = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
		}
	}
	return $rights
}

function ConvertTo-SidEntry {
	# secedit exports "*S-1-..." for most principals but bare names for local
	# accounts it chose to print by name (e.g. "Rat", "Guest").
	param([string]$Entry, [scriptblock]$Resolve)
	if ($Entry -match '^\*(S-[\d-]+)$') { return $Matches[1] }
	$sid = & $Resolve $Entry
	if ($sid) { return $sid }
	return $null
}

function Get-UserRightsPlan {
	param(
		[Parameter(Mandatory)][System.Collections.IDictionary]$Current,
		# Name -> SID string; returns $null if unresolvable.
		[scriptblock]$Resolve = {
			param($name)
			try { ([Security.Principal.NTAccount]$name).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $null }
		},
		# SID -> $true if it's a user account (local or domain), not a group.
		[scriptblock]$IsUser = {
			param($sid)
			$null -ne (Get-CimInstance -ClassName Win32_UserAccount -Filter "SID='$sid'" -ErrorAction SilentlyContinue)
		},
		# SIDs of accounts that services are configured to run as - those keep
		# "Log on as a service" so the service doesn't break.
		[string[]]$ServiceAccounts = @()
	)
	$changes = [ordered]@{}
	$notes = @()

	# Normalize everything to SIDs; keep unresolvable names verbatim so they
	# aren't silently dropped from rights we only prune.
	$bySid = [ordered]@{}
	foreach ($right in $Current.Keys) {
		$bySid[$right] = @(foreach ($e in $Current[$right]) {
				$sid = ConvertTo-SidEntry -Entry $e -Resolve $Resolve
				if ($sid) { [pscustomobject]@{ Sid = $sid; Label = $e } }
				else { [pscustomobject]@{ Sid = $null; Label = $e } }
			})
	}

	# Members of a right as SIDs (or verbatim labels if unresolvable); empty
	# array when the right isn't in the export at all.
	$membersOf = { param($r) @(if ($bySid.Contains($r)) { $bySid[$r] | ForEach-Object { if ($_.Sid) { $_.Sid } else { $_.Label } } }) }

	$isGuest = { param($sid) $sid -eq $script:Sid.Guests -or $sid -match '^S-1-5-21-.+-501$' }
	$isAccountSid = { param($sid) $sid -match '^S-1-5-21-' -and $sid -notmatch '-500$' }
	# Individual users holding a right directly (not via a group) are the
	# classic planted vuln ("Act as part of the OS: Rat"). Batch logon is
	# only reported - scheduled tasks can legitimately need it.
	$reportOnlyRights = @('SeBatchLogonRight')

	foreach ($right in $script:ExactRights.Keys) {
		$want = @($script:ExactRights[$right])
		$have = & $membersOf $right
		$differs = @($want | Where-Object { $_ -notin $have }).Count -gt 0 -or @($have | Where-Object { $_ -notin $want }).Count -gt 0
		if ($differs) {
			$removed = @($have | Where-Object { $_ -notin $want })
			if ($removed) { $notes += "${right}: removed $($removed -join ', ')" }
			$changes[$right] = $want
		}
	}

	foreach ($right in $bySid.Keys) {
		if ($script:ExactRights.Contains($right) -or $right -in $script:DenyRights) { continue }
		$keep = @()
		$removed = @()
		foreach ($m in $bySid[$right]) {
			$drop = ($m.Sid -eq $script:Sid.Anonymous) -or
				($m.Sid -eq $script:Sid.Everyone -and $right -notin $script:EveryoneAllowed) -or
				($m.Sid -and (& $isGuest $m.Sid))
			if ($drop) { $removed += $m.Label; continue }
			if ($m.Sid -and (& $isAccountSid $m.Sid) -and (& $IsUser $m.Sid)) {
				$isServiceAccount = $right -eq 'SeServiceLogonRight' -and $m.Sid -in $ServiceAccounts
				if ($isServiceAccount -or $right -in $reportOnlyRights) {
					$notes += "REVIEW ${right}: user '$($m.Label)' holds this right directly (left in place$(if ($isServiceAccount) { ' - a service runs as it' }))."
				} else {
					$removed += $m.Label
					continue
				}
			}
			$keep += $(if ($m.Sid) { $m.Sid } else { $m.Label })
		}
		if ($removed) {
			$notes += "${right}: removed $($removed -join ', ')"
			$changes[$right] = $keep
		}
	}

	foreach ($right in $script:DenyRights) {
		$have = & $membersOf $right
		if ($have -notcontains $script:Sid.Guests) {
			$changes[$right] = @($have) + $script:Sid.Guests
			$notes += "${right}: added Guests"
		}
	}

	return [pscustomobject]@{ Changes = $changes; Notes = $notes }
}

function Format-PrivilegeRightsInf {
	param([Parameter(Mandatory)][System.Collections.IDictionary]$Changes)
	$lines = foreach ($right in $Changes.Keys) {
		$members = @($Changes[$right] | ForEach-Object { if ($_ -match '^S-[\d-]+$') { "*$_" } else { $_ } })
		'{0} = {1}' -f $right, ($members -join ',')
	}
	return ($lines -join "`r`n")
}

Export-ModuleMember -Function Read-PrivilegeRights, Get-UserRightsPlan, Format-PrivilegeRightsInf
