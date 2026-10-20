[CmdletBinding(SupportsShouldProcess)]
param()

# Detection only - this script never creates, deletes, enables, disables, or
# regroups any account. It enumerates what's actually on the box and tries to
# find the scenario README to cross-check against, so you're reading four log
# lines instead of hunting through Computer Management and a Word doc by hand.

Write-Log -Level Info 'User Audit: enumerating local accounts.'

$builtIn = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount')
$users = Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires
$adminNames = @(
	Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
		Where-Object { $_.ObjectClass -eq 'User' } | ForEach-Object { ($_.Name -split '\\')[-1] }
)

Write-Host "`n=== Local accounts ===" -ForegroundColor Cyan
foreach ($u in $users) {
	$isAdmin = $adminNames -contains $u.Name
	$tag = if ($u.Name -in $builtIn) { ' (built-in)' } else { '' }
	'{0,-20} Enabled={1,-5} Admin={2,-5}{3}' -f $u.Name, $u.Enabled, $isAdmin, $tag
}

#
# Find and read the scenario README (Desktop shortcuts, .url/.lnk targets,
# or C:\aeacus\assets on Aeacus-scored practice images).
#
$readmeText = Get-ScenarioReadmeText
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
$localNames = @($users | Where-Object { $_.Name -notin $builtIn } | ForEach-Object { $_.Name })

if ($roster.Parsed) {
	Write-Host "`n=== Cross-check against README roster ===" -ForegroundColor Cyan
	Write-Log -Level Info ("README lists {0} admin(s): {1}; {2} user(s): {3}" -f $roster.Administrators.Count,
		($roster.Administrators -join ', '), $roster.Users.Count, ($roster.Users -join ', '))
	$authorized = @($roster.Administrators) + @($roster.Users)
	foreach ($u in ($users | Where-Object { $_.Name -notin $builtIn })) {
		$isAdmin = $adminNames -contains $u.Name
		if ($u.Name -notin $authorized) {
			Write-Log -Level Warn "'$($u.Name)' is NOT in the README roster - likely unauthorized account; remove after confirming."
		} elseif ($isAdmin -and $u.Name -notin $roster.Administrators) {
			Write-Log -Level Warn "'$($u.Name)' is an Administrator but the README lists them as a standard user - remove from Administrators."
		} elseif (-not $isAdmin -and $u.Name -in $roster.Administrators) {
			Write-Log -Level Warn "'$($u.Name)' is an authorized administrator but isn't in Administrators - add them."
		}
		if ($u.Name -in $authorized -and -not $u.Enabled) {
			Write-Log -Level Warn "'$($u.Name)' is authorized but DISABLED - enable the account."
		}
	}
	foreach ($name in $authorized) {
		if ($name -notin $localNames -and $name -notin $builtIn) {
			Write-Log -Level Warn "README lists '$name' but no such local account exists - create it (check the README for group/password details)."
		}
	}
	# Hidden/look-alike names (trailing invisible characters, homoglyphs)
	# pass a casual glance; flag anything with non-printable characters.
	foreach ($name in $localNames) {
		if ($name -match '[^\x20-\x7E]') { Write-Log -Level Warn "Account '$name' contains non-ASCII/invisible characters - likely a look-alike of an authorized user." }
	}
	if ($roster.You) { Write-Log -Level Info "README marks '$($roster.You)' as you - don't lock that account out." }
} else {
	Write-Host "`n=== Cross-check against README text ===" -ForegroundColor Cyan
	Write-Log -Level Warn 'Could not find Authorized Administrators/Users lists in the README - falling back to a name-presence check.'
	foreach ($name in $localNames) {
		if ($readmeText -match [regex]::Escape($name)) {
			Write-Log -Level Info "'$name' is mentioned in the README - looks expected, confirm role/admin status by reading context."
		} else {
			Write-Log -Level Warn "'$name' does NOT appear anywhere in the README text - strong candidate for unauthorized, verify and remove by hand if confirmed."
		}
	}
}

Write-Log -Level Warn 'This is a text-based cross-check, not comprehension. Use it to prioritize, not to replace, actually reading the README.'
Write-Log -Level Info 'User Audit: done.'
