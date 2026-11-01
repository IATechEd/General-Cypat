[CmdletBinding(SupportsShouldProcess)]
param()

# Detection only - this script never creates, deletes, enables, disables, or
# regroups any account. It enumerates what's actually on the box and tries to
# find the scenario README to cross-check against, so you're reading four log
# lines instead of hunting through Computer Management and a Word doc by hand.

Write-Log -Level Info 'User Audit: enumerating local accounts.'

# Built-in local users and the Administrators group are identified by SID,
# so renames, localization and same-named domain users do not alter the audit.
$users = @(Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, SID)
# Built-in accounts plus machine/trust accounts (names ending in '$', e.g. a domain controller's DC$).
$isBuiltIn = { param($user) "$($user.SID.Value)" -match '^S-1-5-21-(?:\d+-){3}(?:500|501|503|504)$' -or "$($user.Name)" -match '\$$' }
$adminSids = @(); $adminMembershipVerified = $false
try {
	$adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
	if (-not $adminGroup) { throw 'Built-in Administrators group unavailable.' }
	$members = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop)
	foreach ($member in $members) {
		if (-not $member.SID.Value) { throw 'A group member has no readable SID.' }
		$adminSids += "$($member.SID.Value)"
	}
	$adminMembershipVerified = $true
} catch { Write-Log -Level Warn 'Administrator membership could not be verified; review it manually.' }

Write-Host "`n=== Local accounts ===" -ForegroundColor Cyan
foreach ($u in $users) {
	$isAdmin = if ($adminMembershipVerified -and $u.SID.Value) { "$($u.SID.Value)" -in $adminSids } else { 'unknown' }
	$tag = if (-not $u.SID.Value) { ' (SID unavailable)' } elseif (& $isBuiltIn $u) { ' (built-in)' } else { '' }
	'{0,-20} Enabled={1,-5} Admin={2,-7}{3}' -f $u.Name, $u.Enabled, $isAdmin, $tag
}

#
# Find and read the scenario README (Desktop shortcuts, .url/.lnk targets,
# or C:\aeacus\assets on Aeacus-scored practice images).
#
$noOpenReadme = $WhatIfPreference -or (Test-DryRun) -or (Test-Unattended)
$readmeText = Get-ScenarioReadmeText -NoOpen:$noOpenReadme
if (-not $readmeText) {
	Write-Log -Level Warn 'No readable README found (checked every Desktop and C:\aeacus\assets). Cross-check skipped - verify accounts manually.'
	Write-Log -Level Info 'User Audit: done.'
	return
}

#
# Cross-check against the README's Authorized Administrators / Authorized
# Users lists when they can be parsed; otherwise fall back to "is the name
# mentioned anywhere". Either way this only reports - fix by hand.
#
$roster = ConvertFrom-ReadmeText -Text $readmeText
$localNames = @($users | Where-Object { $_.SID.Value -and -not (& $isBuiltIn $_) } | ForEach-Object { $_.Name })
if (@($users | Where-Object { -not $_.SID.Value }).Count) { Write-Log -Level Warn 'Some local account SIDs could not be verified; review those accounts manually.' }

if ($roster.Parsed -and -not $roster.RosterNeedsReview) {
	Write-Host "`n=== Cross-check against README roster ===" -ForegroundColor Cyan
	Write-Log -Level Info ("README lists {0} admin(s): {1}; {2} user(s): {3}" -f $roster.Administrators.Count,
		($roster.Administrators -join ', '), $roster.Users.Count, ($roster.Users -join ', '))
	$authorized = @($roster.Administrators) + @($roster.Users) + @($roster.AlternateNames)
	foreach ($u in ($users | Where-Object { $_.SID.Value -and -not (& $isBuiltIn $_) })) {
		$isAdmin = if ($adminMembershipVerified -and $u.SID.Value) { "$($u.SID.Value)" -in $adminSids } else { $null }
		if ($u.Name -notin $authorized) {
			Write-Log -Level Warn "'$($u.Name)' is NOT in the parsed README roster - verify, then disable if unauthorized."
		} elseif ($isAdmin -and $u.Name -notin $roster.Administrators) {
			Write-Log -Level Warn "'$($u.Name)' is an Administrator but the README lists them as a standard user - remove from Administrators."
		} elseif ($isAdmin -eq $false -and $u.Name -in $roster.Administrators) {
			Write-Log -Level Warn "'$($u.Name)' is an authorized administrator but isn't in Administrators - add them."
		}
		if ($u.Name -in $authorized -and -not $u.Enabled) {
			Write-Log -Level Warn "'$($u.Name)' is authorized but DISABLED - enable the account."
		}
	}
	foreach ($name in (@($roster.Administrators) + @($roster.Users))) {
		# A roster name is present if it or its printed alternate spelling ("Name Jr.") exists.
		$spellings = @($name) + @(@($roster.AlternateNames) | Where-Object { $_ -and $_.TrimEnd('.') -eq $name })
		if (-not @($spellings | Where-Object { $_ -in @($users | ForEach-Object { $_.Name }) }).Count) {
			Write-Log -Level Warn "README lists '$name' but no such local account exists - create it (check the README for group/password details)."
		}
	}
	# Accounts the README asks for in prose rather than in the roster.
	foreach ($instructed in @(Get-ReadmeAccountInstruction -Text $readmeText)) {
		if ($instructed -notin @($users | ForEach-Object { $_.Name }) -and $instructed -notin @($roster.Administrators) + @($roster.Users)) {
			Write-Log -Level Warn "README asks for a new account '$instructed' (prose instruction) but no such local account exists - create it as a standard user with a secure password unless the README says otherwise."
		}
	}
	# Hidden/look-alike names (trailing invisible characters, homoglyphs)
	# pass a casual glance; flag anything with non-printable characters.
	foreach ($name in $localNames) {
		if ($name -match '[^\x20-\x7E]') { Write-Log -Level Warn "Account '$name' contains non-ASCII or invisible characters; compare spelling carefully (it may be legitimate)." }
	}
	if ($roster.You) { Write-Log -Level Info "README marks '$($roster.You)' as you - don't lock that account out." }
} else {
	Write-Host "`n=== Cross-check against README text ===" -ForegroundColor Cyan
	Write-Log -Level Warn 'README roster may be incomplete - falling back to a name-presence check; review the full README.'
	foreach ($name in $localNames) {
		if ($readmeText -match [regex]::Escape($name)) {
			Write-Log -Level Info "'$name' is mentioned in the README - looks expected, confirm role/admin status by reading context."
		} else {
			Write-Log -Level Warn "'$name' does NOT appear in the extracted README text - verify against the original before disabling."
		}
	}
}

Write-Log -Level Warn 'This is a text-based cross-check, not comprehension. Use it to prioritize, not to replace, actually reading the README.'
Write-Log -Level Info 'User Audit: done.'
