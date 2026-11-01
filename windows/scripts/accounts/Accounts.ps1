[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Accounts: starting.'
$null = Backup-CategoryState -Category Accounts

# Resolve the built-in Administrators group by SID, including on localized
# Windows. Compare member SIDs, not names: a domain user can share a name
# with an unrelated local user. Fail closed if the membership cannot be read.
$adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue
$hasOtherEnabledAdmin = {
	param([string]$ExcludedSid)
	if (-not $adminGroup -or -not $ExcludedSid) { return $false }
	try {
		$localUsers = @(Get-LocalUser -ErrorAction Stop)
		$members = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop)
		foreach ($member in $members) {
			$sid = "$($member.SID.Value)"
			if (-not $sid -or $sid -eq $ExcludedSid) { continue }
			if (@($localUsers | Where-Object { $_.SID.Value -eq $sid -and $_.Enabled }).Count -gt 0) { return $true }
		}
	} catch { Write-Log -Level Warn "Could not verify local administrator membership: $($_.Exception.Message)" }
	return $false
}

$identityEvidence = Get-ServiceTaskIdentityEvidence
$identitySafetyVerified = $identityEvidence.Verified
$serviceAccountSids = $identityEvidence.ServiceAccountSids
$serviceAccountNames = $identityEvidence.ServiceAccountNames
if (-not $identitySafetyVerified) { Write-Log -Level Warn 'Skipped account disable, demotion, password reset and password flags: service/task identity safety is unverified.' }

$guest = Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } | Select-Object -First 1
$winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LimitBlankPasswordUse' -Type DWord -Value 1
$builtInRid = '-(500|501|502|503|504)$'
$isSystemAccount = {
	param($u)
	# Machine and trust accounts (names ending in '$', e.g. a domain controller's own DC$) are never
	# user accounts: resetting or disabling one breaks its secure channel.
	-not $identitySafetyVerified -or $u.Name -match '\$$' -or $u.SID.Value -match $builtInRid -or $u.SID.Value -in $serviceAccountSids -or $u.Name -in $serviceAccountNames -or
	"$($u.Name) $($u.FullName) $($u.Description)" -match '(?i)magistrate|scoring|cyber ?patriot|\bccs\b|aeacus|phocus|sarpedon'
}
# The primary/auto-login account keeps a non-expiring password: READMEs warn
# that changing it "may lock you out", and an expired password forces exactly
# that change at the next logon.
$protected = @($env:USERNAME)
if ($winlogon.DefaultUserName) { $protected += $winlogon.DefaultUserName }
$readmeText = Get-ScenarioReadmeText -NoOpen
if ($readmeText) { $you = (ConvertFrom-ReadmeText -Text $readmeText).You; if ($you) { $protected += $you } }
Write-Log -Level Info "Password expiry left alone for primary account(s): $(($protected | Select-Object -Unique) -join ', ')"

# Guest uses the same identity and primary-account guards as other disables.
if ($identitySafetyVerified -and $guest -and $guest.Name -notin $protected -and
	$guest.Name -notin $serviceAccountNames -and $guest.SID.Value -notin $serviceAccountSids -and
	(& $hasOtherEnabledAdmin $guest.SID.Value) -and $PSCmdlet.ShouldProcess($guest.Name, 'Disable')) {
	Disable-LocalUser -Name $guest.Name
	Write-Log -Level Info 'Guest account disabled.'
}

$expiryRetry = @()
foreach ($u in (Get-LocalUser | Where-Object { -not (& $isSystemAccount $_) })) {
	if (-not $u.PasswordRequired -and $PSCmdlet.ShouldProcess($u.Name, 'Require a password')) {
		net user $u.Name /passwordreq:yes | Out-Null
		Write-Log -Level Info "Account '$($u.Name)': password now required."
	}
	if ($null -eq $u.PasswordExpires -and $u.Name -notin $protected -and $PSCmdlet.ShouldProcess($u.Name, 'Clear "password never expires"')) {
		# One account failing must not stop the rest. Set-LocalUser revalidates the
		# stored password against the current policy and can throw
		# InvalidPasswordException for a weak existing password, so fall back to
		# clearing only the DONT_EXPIRE_PASSWORD flag (0x10000) through ADSI.
		try {
			Set-LocalUser -Name $u.Name -PasswordNeverExpires $false -ErrorAction Stop
			Write-Log -Level Info "Account '$($u.Name)': password set to expire per policy."
		} catch {
			try {
				$adsiUser = [ADSI]"WinNT://./$($u.Name),user"
				$adsiUser.UserFlags = [int]$adsiUser.UserFlags.Value -band (-bnot 0x10000)
				$adsiUser.SetInfo()
				Write-Log -Level Info "Account '$($u.Name)': password set to expire per policy (flag cleared directly: $($_.Exception.GetType().Name))."
			} catch {
				Write-Log -Level Warn "Account '$($u.Name)': could not clear 'password never expires': $($_.Exception.Message)"
				# A weak existing password blocks the change; retry after the password reset below.
				$expiryRetry += $u.Name
			}
		}
	}
	if (-not $u.UserMayChangePassword -and $PSCmdlet.ShouldProcess($u.Name, 'Allow user to change password')) {
		net user $u.Name /passwordchg:yes | Out-Null
		Write-Log -Level Info "Account '$($u.Name)': user may now change password."
	}
}

#
# Tier 1, precondition-checked: disabling Administrator is a scored item and
# low-risk once we've confirmed another *enabled* admin exists - no need to
# also ask, the precondition already covers the lockout case. Promoted from
# Tier 2 for the competition use case (operator is at the console).
#
$builtInAdmin = Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' } | Select-Object -First 1
if ($identitySafetyVerified -and $builtInAdmin -and $builtInAdmin.Enabled -and $builtInAdmin.Name -notin $protected -and $builtInAdmin.Name -notin $serviceAccountNames -and
	$builtInAdmin.SID.Value -notin $serviceAccountSids -and (& $hasOtherEnabledAdmin $builtInAdmin.SID.Value)) {
	if ($PSCmdlet.ShouldProcess($builtInAdmin.Name, 'Disable')) {
		Disable-LocalUser -Name $builtInAdmin.Name
		Write-Log -Level Info 'Administrator account disabled.'
	}
} elseif ($builtInAdmin -and $builtInAdmin.Enabled) {
	Write-Log -Level Warn 'Skipped disabling Administrator: identity safety, primary-account protection or another enabled local administrator could not be verified.'
}

if (Confirm-Action 'Rename the built-in Administrator and Guest accounts') {
	foreach ($account in @($builtInAdmin, $guest) | Where-Object { $_ }) {
		if (-not $identitySafetyVerified -or $account.Name -in $protected -or
			$account.Name -in $serviceAccountNames -or $account.SID.Value -in $serviceAccountSids) {
			Write-Log -Level Warn "Skipped renaming '$($account.Name)': primary or service/task identity protection could not be assured."
			continue
		}
		$newName = Read-Host "New name for '$($account.Name)'"
		if ($newName -and $PSCmdlet.ShouldProcess($account.Name, "Rename to $newName")) {
			Rename-LocalUser -Name $account.Name -NewName $newName -ErrorAction Stop
		}
	}
}

# Unauthorized-account detection lives in scripts\accounts\UserAudit.ps1 now -
# it reads the scenario README directly instead of requiring a hand-typed
# list, and never modifies accounts either way.

#
# Tier 2: make accounts match the README's Authorized Administrators / Users
# lists. Each step shows exactly what it will do and asks first - the README
# is parsed from text, so a human confirms. Never touches built-in accounts,
# the README's "(you)" account, or the account running this script.
#
# Shared by the README fixes and the password reset below: one password for
# every created/reset account.
# One configured password for every created/reset account.
$meetsPolicy = { param($plain) $plain.Length -ge 14 -and $plain -cmatch '[A-Z]' -and $plain -cmatch '[a-z]' -and $plain -match '\d' -and $plain -match '[^A-Za-z0-9]' }
$getPassword = {
	param($user)
	if ($null -eq $script:chosenPassword) {
		$default = "$($Scenario.DefaultPassword)"
		if (-not $default -or -not (& $meetsPolicy $default)) {
			throw 'Set a valid DefaultPassword in cnf\scenario.psd1 before creating accounts or resetting passwords (14+ characters, upper/lower/digit/symbol).'
		}
		$script:chosenPassword = ConvertTo-SecureString $default -AsPlainText -Force
		Write-Log -Level Info 'Created/reset accounts use the configured shared password.'
	}
	return $script:chosenPassword
}
$script:chosenPassword = $null
$self = @($protected) | Where-Object { $_ } | Select-Object -Unique
$missing = @()

$roster = if ($readmeText) { ConvertFrom-ReadmeText -Text $readmeText } else { $null }
if ($roster -and $roster.Parsed -and -not $roster.RosterNeedsReview -and $adminGroup) {
	Write-Log -Level Warn "Parsed README roster (verify against the complete README): administrators: $($roster.Administrators -join ', '); users: $($roster.Users -join ', ')."
	$rosterConfirmed = Confirm-Action 'Have you checked that BOTH parsed lists above are complete and correct? Proceed with account reconciliation'
} else {
	$rosterConfirmed = $false
	Write-Log -Level Warn 'Account reconciliation skipped: the README roster may be incomplete, or the local Administrators group could not be found. Review accounts manually.'
}
if ($rosterConfirmed) {
	$authAdmins = @($roster.Administrators)
	# Accounts the README requests in prose ("create an account for Player 'X'") are
	# authorized too; creating them stays behind the confirmation prompt below.
	$instructedAccounts = @(Get-ReadmeAccountInstruction -Text $readmeText)
	$authorized = $authAdmins + @($roster.Users) + @($roster.AlternateNames) + $instructedAccounts
	$allLocalUsers = @(Get-LocalUser)
	$local = @($allLocalUsers | Where-Object { -not (& $isSystemAccount $_) })
	$members = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop)
	# Membership detection must include protected users too: filtering them out
	# makes an existing administrator appear absent from the group.
	$adminNames = @($allLocalUsers | Where-Object { $_.SID.Value -in @($members | ForEach-Object { $_.SID.Value }) } | ForEach-Object { $_.Name })

	# Unlisted accounts are disabled, never deleted: a disabled account can
	# be re-enabled if the README parse was wrong; a deleted one (and its
	# profile/forensic evidence) can't be brought back.
	$unlisted = @($local | Where-Object { $_.Name -notin $authorized -and $_.Name -notin $self -and $_.Enabled } | ForEach-Object { $_.Name })
	if ($unlisted -and (Confirm-Action "Disable account(s) not in the README: $($unlisted -join ', ')")) {
		foreach ($n in $unlisted) {
			$target = Get-LocalUser -Name $n -ErrorAction Stop
			if (-not (& $hasOtherEnabledAdmin $target.SID.Value)) { Write-Log -Level Warn "Skipped disabling '$n': no other enabled local administrator was found."; continue }
			if ($PSCmdlet.ShouldProcess($n, 'Disable local account')) { Disable-LocalUser -Name $n; Write-Log -Level Warn "Disabled unauthorized account '$n'." }
		}
	}
	$eligibleNames = @($local | ForEach-Object { $_.Name })
	$extraAdmins = @($adminNames | Where-Object { $_ -in $eligibleNames -and $_ -notin $authAdmins -and $_ -notin $self })
	if ($extraAdmins -and (Confirm-Action "Remove from Administrators (README lists them as standard users or not at all): $($extraAdmins -join ', ')")) {
		foreach ($n in $extraAdmins) {
			$target = Get-LocalUser -Name $n -ErrorAction Stop
			if (-not (& $hasOtherEnabledAdmin $target.SID.Value)) { Write-Log -Level Warn "Skipped demoting '$n': no other enabled local administrator was found."; continue }
			if ($PSCmdlet.ShouldProcess($n, 'Remove from Administrators')) { Remove-LocalGroupMember -Group $adminGroup.Name -Member $target.SID.Value -ErrorAction Stop; Write-Log -Level Warn "Removed '$n' from Administrators." }
		}
	}
	$missingAdmins = @(if ($identitySafetyVerified) {
		foreach ($name in $authAdmins) {
			$target = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
			if ($target -and $name -notin $adminNames -and -not (& $isSystemAccount $target)) { $name }
		}
	} else { Write-Log -Level Warn 'Skipped administrator promotions: service/task identity safety is unverified.' })
	if ($missingAdmins -and (Confirm-Action "Add to Administrators (README lists them as administrators): $($missingAdmins -join ', ')")) {
		foreach ($n in $missingAdmins) {
			if ($PSCmdlet.ShouldProcess($n, 'Add to Administrators')) {
				$target = Get-LocalUser -Name $n -ErrorAction Stop
				Add-LocalGroupMember -Group $adminGroup.Name -Member $target.SID.Value -ErrorAction Stop
				Write-Log -Level Info "Added '$n' to Administrators."
			}
		}
	}
	$disabled = @($local | Where-Object { $_.Name -in $authorized -and -not $_.Enabled } | ForEach-Object { $_.Name })
	if ($disabled -and (Confirm-Action "Enable authorized account(s) that are disabled: $($disabled -join ', ')")) {
		foreach ($n in $disabled) { if ($PSCmdlet.ShouldProcess($n, 'Enable')) { Enable-LocalUser -Name $n; Write-Log -Level Info "Enabled '$n'." } }
	}
	# AlternateNames only widen who counts as authorized; they are alternate
	# spellings of roster names, so they must never be created as extra accounts.
	$missing = @(@($authAdmins) + @($roster.Users) + $instructedAccounts | Where-Object {
			$rosterName = $_
			$spellings = @($rosterName) + @(@($roster.AlternateNames) | Where-Object { $_ -and $_.TrimEnd('.') -eq $rosterName })
			-not (@($spellings | Where-Object { Get-LocalUser -Name $_ -ErrorAction SilentlyContinue }).Count)
		})
	if ($missing -and (Confirm-Action "Create account(s) listed in the README but missing: $($missing -join ', ')")) {
		foreach ($n in $missing) {
			if ($PSCmdlet.ShouldProcess($n, 'Create local account')) {
				# Resolve the built-in Users group before creation; names vary by locale.
				$usersGroup = Get-LocalGroup -SID 'S-1-5-32-545' -ErrorAction Stop
				if (-not $usersGroup) { throw 'Could not resolve the built-in Users group; account creation skipped.' }
				$null = @(Get-LocalGroupMember -Group $usersGroup.Name -ErrorAction Stop)
				$created = New-LocalUser -Name $n -Password (& $getPassword $n) -PasswordNeverExpires:$false -ErrorAction Stop
				try {
					if (-not $created.SID) { throw 'The new account SID was not returned.' }
					$usersMembers = @(Get-LocalGroupMember -Group $usersGroup.Name -ErrorAction Stop)
					if ($created.SID.Value -notin @($usersMembers | ForEach-Object { $_.SID.Value })) {
						Add-LocalGroupMember -Group $usersGroup.Name -Member $created.SID.Value -ErrorAction Stop
					}
					if ($n -in $authAdmins) { Add-LocalGroupMember -Group $adminGroup.Name -Member $created.SID.Value -ErrorAction Stop }
				} catch {
					Write-Log -Level Warn "Created '$n' but could not complete group membership; the account is retained for manual review."
					throw
				}
				Write-Log -Level Info "Created account '$n'$(if ($n -in $authAdmins) { ' (administrator)' })."
			}
		}
	}
}

#
# Tier 2: new password for every local user except you (the account running
# this and the README's "(you)") - works with or without a readable README.
#
# Weak/unknown passwords are the most common scored account item and
# can't be detected - resetting every other user is the reliable fix.
$resettable = @(Get-LocalUser | Where-Object { -not (& $isSystemAccount $_) -and $_.Name -notin $self -and $_.Name -notin $missing } | ForEach-Object { $_.Name })
$skipped = @(Get-LocalUser | Where-Object { (& $isSystemAccount $_) -and $_.SID.Value -notmatch '-(500|501|503|504)$' } | ForEach-Object { $_.Name })
if ($skipped) { Write-Log -Level Info "Left alone (krbtgt / scoring engine / service accounts): $($skipped -join ', ')" }
if ($resettable -and (Confirm-Action "Set the new password for every user except you ($($self -join '/')): $($resettable -join ', ')")) {
	foreach ($n in $resettable) {
		if ($PSCmdlet.ShouldProcess($n, 'Set new password')) { Set-LocalUser -Name $n -Password (& $getPassword $n); Write-Log -Level Info "New password set for '$n'." }
	}
	# Accounts whose 'password never expires' flag was blocked by a weak old password.
	foreach ($n in @($expiryRetry | Where-Object { $_ -in $resettable -and $_ -notin $protected })) {
		if ($PSCmdlet.ShouldProcess($n, 'Clear "password never expires" after password reset')) {
			try { Set-LocalUser -Name $n -PasswordNeverExpires $false -ErrorAction Stop; Write-Log -Level Info "Account '$n': password set to expire per policy (after reset)." }
			catch { Write-Log -Level Warn "Account '$n': still could not clear 'password never expires': $($_.Exception.Message)" }
		}
	}
}
Write-Log -Level Info 'Accounts: done.'
