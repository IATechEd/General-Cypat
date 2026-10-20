[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Accounts: starting.'
$null = Backup-CategoryState -Category Accounts

#
# Tier 1: safe, auto-applied
#
if ($PSCmdlet.ShouldProcess('Guest account', 'Disable')) {
	net user Guest /active:no | Out-Null
	Write-Log -Level Info 'Guest account disabled.'
}

Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LimitBlankPasswordUse' -Type DWord -Value 1

#
# Tier 1: per-account password flags on every non-built-in local user.
# Built-ins are matched by RID so renamed ones are still skipped
# (500 Administrator, 501 Guest, 503 DefaultAccount, 504 WDAGUtilityAccount).
# Side effect to know about: clearing "never expires" means an account whose
# password is older than the max age must change it at its *next* logon -
# the current session isn't affected.
#
$builtInRid = '-(500|501|503|504)$'
# The primary/auto-login account keeps a non-expiring password: READMEs warn
# that changing it "may lock you out", and an expired password forces exactly
# that change at the next logon.
$protected = @($env:USERNAME)
$winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($winlogon.DefaultUserName) { $protected += $winlogon.DefaultUserName }
$readmeText = Get-ScenarioReadmeText -NoOpen
if ($readmeText) { $you = (ConvertFrom-ReadmeText -Text $readmeText).You; if ($you) { $protected += $you } }
Write-Log -Level Info "Password expiry left alone for primary account(s): $(($protected | Select-Object -Unique) -join ', ')"

foreach ($u in (Get-LocalUser | Where-Object { $_.SID.Value -notmatch $builtInRid })) {
	if (-not $u.PasswordRequired -and $PSCmdlet.ShouldProcess($u.Name, 'Require a password')) {
		net user $u.Name /passwordreq:yes | Out-Null
		Write-Log -Level Info "Account '$($u.Name)': password now required."
	}
	if ($null -eq $u.PasswordExpires -and $u.Name -notin $protected -and $PSCmdlet.ShouldProcess($u.Name, 'Clear "password never expires"')) {
		Set-LocalUser -Name $u.Name -PasswordNeverExpires $false
		Write-Log -Level Info "Account '$($u.Name)': password set to expire per policy."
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
$otherAdmins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
	Where-Object { $_.ObjectClass -eq 'User' -and $_.Name -notmatch '\\Administrator$' }
$otherEnabledAdmins = $otherAdmins | Where-Object {
	$name = ($_.Name -split '\\')[-1]
	(Get-LocalUser -Name $name -ErrorAction SilentlyContinue).Enabled -eq $true
}

if ($otherEnabledAdmins.Count -ge 1) {
	if ($PSCmdlet.ShouldProcess('Administrator account', 'Disable')) {
		net user Administrator /active:no | Out-Null
		Write-Log -Level Info 'Administrator account disabled.'
	}
} else {
	Write-Log -Level Warn 'Skipped disabling Administrator: no other enabled local administrator was found (would risk lockout).'
}

if (Confirm-Action 'Rename the built-in Administrator and Guest accounts') {
	$newAdminName = Read-Host 'New name for Administrator account'
	$newGuestName = Read-Host 'New name for Guest account'
	if ($newAdminName -and $PSCmdlet.ShouldProcess('Administrator account', "Rename to $newAdminName")) {
		Rename-LocalUser -Name 'Administrator' -NewName $newAdminName -ErrorAction SilentlyContinue
	}
	if ($newGuestName -and $PSCmdlet.ShouldProcess('Guest account', "Rename to $newGuestName")) {
		Rename-LocalUser -Name 'Guest' -NewName $newGuestName -ErrorAction SilentlyContinue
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
$roster = if ($readmeText) { ConvertFrom-ReadmeText -Text $readmeText } else { $null }
if ($roster -and $roster.Parsed) {
	$authAdmins = @($roster.Administrators)
	$authorized = $authAdmins + @($roster.Users)
	$self = @($env:USERNAME, $roster.You) | Where-Object { $_ }
	$local = @(Get-LocalUser | Where-Object { $_.SID.Value -notmatch $builtInRid })
	$adminNames = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
			Where-Object { $_.ObjectClass -eq 'User' -and $_.PrincipalSource -eq 'Local' } | ForEach-Object { ($_.Name -split '\\')[-1] })
	$accountsDir = Join-Path (Get-StateRoot) 'Accounts'
	$newPasswords = [ordered]@{}
	$getPassword = {
		param($user)
		if ($null -eq $script:chosenPassword) {
			$entered = Read-Host 'Password for created/reset accounts (Enter = random per account, saved to the run folder)' -AsSecureString
			$script:chosenPassword = if ($entered -and $entered.Length -gt 0) { $entered } else { $false }
		}
		if ($script:chosenPassword) { return $script:chosenPassword }
		$plain = New-RandomPassword
		$newPasswords[$user] = $plain
		return (ConvertTo-SecureString $plain -AsPlainText -Force)
	}
	$script:chosenPassword = $null

	$unlisted = @($local | Where-Object { $_.Name -notin $authorized -and $_.Name -notin $self } | ForEach-Object Name)
	if ($unlisted -and (Confirm-Action "Delete account(s) not in the README: $($unlisted -join ', ')")) {
		foreach ($n in $unlisted) {
			if ($PSCmdlet.ShouldProcess($n, 'Delete local account')) { Remove-LocalUser -Name $n; Write-Log -Level Warn "Deleted unauthorized account '$n'." }
		}
	}
	$extraAdmins = @($adminNames | Where-Object { $_ -notin $authAdmins -and $_ -notin $self -and $_ -ne 'Administrator' -and (Get-LocalUser -Name $_ -ErrorAction SilentlyContinue) })
	if ($extraAdmins -and (Confirm-Action "Remove from Administrators (README lists them as standard users or not at all): $($extraAdmins -join ', ')")) {
		foreach ($n in $extraAdmins) {
			if ($PSCmdlet.ShouldProcess($n, 'Remove from Administrators')) { Remove-LocalGroupMember -Group 'Administrators' -Member $n; Write-Log -Level Warn "Removed '$n' from Administrators." }
		}
	}
	$missingAdmins = @($authAdmins | Where-Object { $_ -notin $adminNames -and (Get-LocalUser -Name $_ -ErrorAction SilentlyContinue) })
	if ($missingAdmins -and (Confirm-Action "Add to Administrators (README lists them as administrators): $($missingAdmins -join ', ')")) {
		foreach ($n in $missingAdmins) {
			if ($PSCmdlet.ShouldProcess($n, 'Add to Administrators')) { Add-LocalGroupMember -Group 'Administrators' -Member $n; Write-Log -Level Info "Added '$n' to Administrators." }
		}
	}
	$disabled = @($local | Where-Object { $_.Name -in $authorized -and -not $_.Enabled } | ForEach-Object Name)
	if ($disabled -and (Confirm-Action "Enable authorized account(s) that are disabled: $($disabled -join ', ')")) {
		foreach ($n in $disabled) { if ($PSCmdlet.ShouldProcess($n, 'Enable')) { Enable-LocalUser -Name $n; Write-Log -Level Info "Enabled '$n'." } }
	}
	$missing = @($authorized | Where-Object { -not (Get-LocalUser -Name $_ -ErrorAction SilentlyContinue) })
	if ($missing -and (Confirm-Action "Create account(s) listed in the README but missing: $($missing -join ', ')")) {
		foreach ($n in $missing) {
			if ($PSCmdlet.ShouldProcess($n, 'Create local account')) {
				New-LocalUser -Name $n -Password (& $getPassword $n) -PasswordNeverExpires:$false | Out-Null
				Add-LocalGroupMember -Group 'Users' -Member $n -ErrorAction SilentlyContinue
				if ($n -in $authAdmins) { Add-LocalGroupMember -Group 'Administrators' -Member $n }
				Write-Log -Level Info "Created account '$n'$(if ($n -in $authAdmins) { ' (administrator)' })."
			}
		}
	}
	# Weak/unknown passwords are the most common scored account item and
	# can't be detected - resetting every other user is the reliable fix.
	$resettable = @(Get-LocalUser | Where-Object { $_.SID.Value -notmatch $builtInRid -and $_.Name -notin $self -and $_.Name -in $authorized -and $_.Name -notin $missing } | ForEach-Object Name)
	if ($resettable -and (Confirm-Action "Set a new strong password for every authorized user except you: $($resettable -join ', ')")) {
		foreach ($n in $resettable) {
			if ($PSCmdlet.ShouldProcess($n, 'Set new password')) { Set-LocalUser -Name $n -Password (& $getPassword $n); Write-Log -Level Info "New password set for '$n'." }
		}
	}
	if ($newPasswords.Count -gt 0 -and -not (Test-DryRun)) {
		New-Item -ItemType Directory -Path $accountsDir -Force | Out-Null
		$newPasswords.GetEnumerator() | ForEach-Object { "{0}`t{1}" -f $_.Key, $_.Value } | Set-Content -Path (Join-Path $accountsDir 'new-passwords.txt')
		Write-Log -Level Warn "Generated passwords saved to $accountsDir\new-passwords.txt - keep it, delete it after the round."
	}
}

Write-Log -Level Info 'Accounts: done.'
