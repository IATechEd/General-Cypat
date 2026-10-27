[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Local Policy: capturing rollback snapshot.'
$snapshot = Backup-CategoryState -Category LocalPolicy

$isDomainJoined = $false
$isDomainController = $false
try {
	$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
	$isDomainJoined = $cs.PartOfDomain
	# DomainRole 4/5 = backup/primary domain controller
	$isDomainController = $cs.DomainRole -ge 4
} catch {
	Write-Log -Level Warn "Could not determine domain-join status ($($_.Exception.Message)); assuming standalone."
}
if ($isDomainController) {
	Write-Log -Level Warn ('Domain controller: account policy, user rights and security options set here are ' +
		'overridden by the Default Domain / Default Domain Controllers GPOs at the next gpupdate. ' +
		'Set them in gpmc.msc as well (or they will not score).')
}

#
# Tier 1: password & lockout policy. Promoted from confirm-gated - on a
# competition image the operator is at the console, not remote, so lockout
# thresholds don't risk cutting the current session, and this is consistently
# one of the highest-value scored buckets. Snapshot above still covers rollback.
#
if ($PSCmdlet.ShouldProcess('Local account policy', 'Apply password/lockout baseline')) {
	# Values chosen to land inside every range seen in practice-image scoring
	# configs (e.g. length 14-20, min age 5-100, history 5-100, lockout 5-10).
	net accounts /minpwlen:14 /maxpwage:90 /minpwage:5 /uniquepw:24 | Out-Null
	net accounts /lockoutthreshold:10 /lockoutduration:30 /lockoutwindow:30 | Out-Null
	Write-Log -Level Info 'Password and lockout policy applied.'
}

#
# Never lock out the people running this. A new maximum password age
# instantly expires any password older than it - including the primary
# account's (images are built years before the round), and on a domain
# controller net accounts changes the *domain* policy. Protected accounts
# (you, the README's "(you)", the auto-login user) whose password is already
# past the new maximum are set to "password never expires".
#
$maxAgeDays = 90
$readmeText = Get-ScenarioReadmeText -NoOpen
$winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
$protectedNames = @(@($env:USERNAME, $winlogon.DefaultUserName, $(if ($readmeText) { (ConvertFrom-ReadmeText -Text $readmeText).You })) |
		Where-Object { $_ } | Select-Object -Unique)
foreach ($name in $protectedNames) {
	$local = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
	if ($local) {
		if ($local.PasswordExpires -and $local.PasswordLastSet -and $local.PasswordLastSet -lt (Get-Date).AddDays(-$maxAgeDays) -and
			$PSCmdlet.ShouldProcess($name, 'Password never expires (would be expired by the new policy)')) {
			Set-LocalUser -Name $name -PasswordNeverExpires $true
			Write-Log -Level Warn "'$name' (you / primary account) has a password older than $maxAgeDays days - set it to never expire so the new policy doesn't lock you out."
		}
		continue
	}
	if ($isDomainJoined) {
		try {
			$found = ([adsisearcher]"(&(objectCategory=person)(sAMAccountName=$name))").FindOne()
			if (-not $found) { continue }
			$entry = $found.GetDirectoryEntry()
			$uac = [int]$entry.Properties['userAccountControl'].Value
			$lastSet = [DateTime]::FromFileTimeUtc($found.Properties['pwdlastset'][0])
			$neverExpires = ($uac -band 0x10000) -ne 0
			if (-not $neverExpires -and $lastSet -lt (Get-Date).ToUniversalTime().AddDays(-$maxAgeDays) -and
				$PSCmdlet.ShouldProcess("domain account $name", 'Password never expires (would be expired by the new policy)')) {
				$entry.Properties['userAccountControl'].Value = $uac -bor 0x10000
				$entry.CommitChanges()
				Write-Log -Level Warn "Domain account '$name' (you / primary account) has a password older than $maxAgeDays days - set it to never expire so the new policy doesn't lock you out."
			}
		} catch { Write-Log -Level Warn "Could not check domain account '$name' for expiry: $($_.Exception.Message) - make sure you can still log in." }
	}
}

#
# Password complexity and reversible encryption have no net accounts switch -
# they only live in secedit's System Access area. User Rights Assignment goes
# in the same INF. Only the keys listed are written, so everything net
# accounts just set is left untouched.
#
# Accounts that services actually run as keep "Log on as a service".
$serviceAccounts = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
		ForEach-Object { $_.StartName } | Where-Object { $_ -and $_ -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)' } |
		Sort-Object -Unique | ForEach-Object {
			try { ([Security.Principal.NTAccount]($_ -replace '^\.\\', "$env:COMPUTERNAME\")).Translate([Security.Principal.SecurityIdentifier]).Value } catch { Write-Verbose "Unresolvable service account: $_" }
		})
$userRights = Get-UserRightsPlan -Current (Read-PrivilegeRights -InfPath (Join-Path $snapshot 'secedit.inf')) -ServiceAccounts $serviceAccounts
foreach ($note in $userRights.Notes) {
	if ($note -like 'REVIEW*') { Write-Log -Level Warn "User rights $note" } else { Write-Log -Level Info "User rights $note" }
}
# "Access this computer from the network" holds Everyone by default. Swapping
# it for Authenticated Users is scored, but stops guest/anonymous access to
# shares - which a scenario may need - so it's asked, not automatic.
$networkRight = 'SeNetworkLogonRight'
$networkMembers = if ($userRights.Changes.Contains($networkRight)) { @($userRights.Changes[$networkRight]) }
else { @((Read-PrivilegeRights -InfPath (Join-Path $snapshot 'secedit.inf'))[$networkRight] | ForEach-Object { $_ -replace '^\*', '' }) }
if ($networkMembers -contains 'S-1-1-0' -and
	(Confirm-Action "Replace Everyone with Authenticated Users in 'Access this computer from the network' (guest/anonymous share access stops - say n if the README needs it)")) {
	$userRights.Changes[$networkRight] = @(@($networkMembers | Where-Object { $_ -ne 'S-1-1-0' }) + 'S-1-5-11' | Select-Object -Unique)
	Write-Log -Level Info "User rights ${networkRight}: Everyone replaced with Authenticated Users."
}
$areas = 'SECURITYPOLICY'
$privilegeSection = ''
if ($userRights.Changes.Count -gt 0) {
	$areas = 'SECURITYPOLICY USER_RIGHTS'
	$privilegeSection = "[Privilege Rights]`r`n$(Format-PrivilegeRightsInf -Changes $userRights.Changes)`r`n"
}
if ($PSCmdlet.ShouldProcess('Local security policy', 'Enable password complexity, disable reversible encryption, fix user rights')) {
	# Work in local temp: state\ may sit on a VM shared folder (UNC), and
	# secedit's Jet database doesn't behave on network paths.
	$work = Join-Path $env:TEMP "hardening-secedit-$PID"
	New-Item -ItemType Directory -Path $work -Force | Out-Null
	$inf = Join-Path $work 'apply.inf'
	@"
[Unicode]
Unicode=yes
[System Access]
PasswordComplexity = 1
ClearTextPassword = 0
ForceLogoffWhenHourExpire = 1
$privilegeSection[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Set-Content -Path $inf -Encoding Unicode
	Copy-Item -Path $inf -Destination $snapshot
	# Separate db so the system's secedit.sdb isn't rewritten with just these keys.
	secedit /configure /db (Join-Path $work 'apply.sdb') /cfg $inf /areas $areas.Split(' ') /quiet | Out-Null
	if ($LASTEXITCODE -ne 0) {
		Write-Log -Level Warn "secedit /configure exited $LASTEXITCODE - see $env:windir\security\logs\scesrv.log."
	} else {
		Write-Log -Level Info 'Password complexity enabled, reversible encryption disabled, user rights applied.'
	}

	# Read the live policy back - secedit can report success and still skip
	# entries (e.g. an unresolvable account name), so check what stuck.
	$verify = Join-Path $work 'verify.inf'
	secedit /export /cfg $verify /quiet | Out-Null
	if (Test-Path $verify) {
		$live = Get-Content -Path $verify
		foreach ($expect in 'PasswordComplexity = 1', 'ClearTextPassword = 0') {
			if ($live -notcontains $expect) { Write-Log -Level Warn "Verify: '$expect' did not stick." }
		}
		$leftover = Get-UserRightsPlan -Current (Read-PrivilegeRights -InfPath $verify) -ServiceAccounts $serviceAccounts
		if ($leftover.Changes.Count -gt 0) {
			Write-Log -Level Warn "Verify: user rights still off-baseline after apply: $($leftover.Changes.Keys -join ', ')"
		} else {
			Write-Log -Level Info 'Verify: user rights match baseline.'
		}
	}
	Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}

#
# Tier 1: Security Options - safe registry writes, session-independent.
#
$settings = @(
	# Network access / anonymous
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymousSAM'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymous'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'EveryoneIncludesAnonymous'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LSAAnonymousNameLookup'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'ForceGuest'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'DisableDomainCreds'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictRemoteSAM'; Type = 'String'; Value = 'O:BAG:BAD:(A;;RC;;;BA)' }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'UseMachineId'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'AllowNullSessionFallback'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u'; Name = 'AllowOnlineID'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'EnablePlainTextPassword'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; Name = 'EnableForcedLogOff'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; Name = 'NullSessionPipes'; Type = 'MultiString'; Value = @() }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; Name = 'NullSessionShares'; Type = 'MultiString'; Value = @() }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'; Name = 'RestrictNullSessAccess'; Type = 'DWord'; Value = 1 }
	# NTLM / LM hashing
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'NoLMHash'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel'; Type = 'DWord'; Value = 5 }
	# Interactive logon
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DontDisplayLastUserName'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DontDisplayLockedUserId'; Type = 'DWord'; Value = 3 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableCAD'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'InactivityTimeoutSecs'; Type = 'DWord'; Value = 900 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'MaxDevicePasswordFailedAttempts'; Type = 'DWord'; Value = 10 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'PasswordExpiryWarning'; Type = 'DWord'; Value = 14 }
	# Audit / cryptography
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'CrashOnAuditFail'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography'; Name = 'ForceKeyProtection'; Type = 'DWord'; Value = 1 }
	# Microsoft Network Client/Server signing
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'EnableSecuritySignature'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; Type = 'DWord'; Value = 1 }
	# Devices
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'UndockWithoutLogon'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers'; Name = 'AddPrinterDrivers'; Type = 'DWord'; Value = 1 }
	# Recovery Console / Shutdown
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole'; Name = 'SecurityLevel'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole'; Name = 'SetCommand'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ShutdownWithoutLogon'; Type = 'DWord'; Value = 0 }
	# System objects
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel'; Name = 'ObCaseInsensitive'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; Name = 'ProtectionMode'; Type = 'DWord'; Value = 1 }
	# User Account Control
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'FilterAdministratorToken'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableUIADesktopToggle'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; Type = 'DWord'; Value = 2 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorUser'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableInstallerDetection'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableSecureUIAPaths'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'PromptOnSecureDesktop'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableVirtualization'; Type = 'DWord'; Value = 1 }
)
foreach ($s in $settings) {
	Set-RegistryValue -Path $s.Path -Name $s.Name -Type $s.Type -Value $s.Value -SnapshotDir $snapshot
}
Write-Log -Level Info 'Local Policy: security options applied.'

#
# Tier 2: "Only elevate executables that are signed and validated". Scored on
# some images, but it blocks every unsigned installer/tool you try to run as
# admin afterwards - so it's asked, never automatic.
#
if (Confirm-Action 'Only allow elevation of signed executables (blocks unsigned installers/tools from running as admin)') {
	Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ValidateAdminCodeSignatures' -Type DWord -Value 1 -SnapshotDir $snapshot
	Write-Log -Level Info 'Elevation now requires signed executables.'
}

#
# Tier 1, domain-guarded: NTLM "deny all" restrictions can break domain
# authentication, so they're skipped entirely (not even asked) on a
# domain-joined machine and applied automatically on a standalone one.
#
# Deny-all incoming NTLM also blocks SMB share and RDP logons from other
# machines with local accounts, so it's skipped when the scenario needs either.
$ntlmDependent = @(@($Scenario.CriticalServices) | Where-Object { $_ -in 'LanmanServer', 'TermService' })
if ($isDomainJoined) {
	Write-Log -Level Warn 'Machine is domain-joined: skipped NTLM deny-all restrictions (would risk breaking domain auth).'
} elseif ($ntlmDependent -or $Scenario.RdpRequired) {
	Write-Log -Level Warn 'Scenario needs file sharing or RDP (cnf\scenario.psd1): skipped NTLM deny-all restrictions (would block remote logons).'
} elseif (-not (Confirm-Action 'Block ALL incoming and outgoing NTLM authentication (breaks SMB/RDP logons to and from other machines with local accounts)')) {
	Write-Log -Level Info 'Skipped NTLM deny-all restrictions (declined).'
} else {
	$ntlmSettings = @(
		@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'RestrictSendingNTLMTraffic'; Type = 'DWord'; Value = 2 }
		@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'RestrictReceivingNTLMTraffic'; Type = 'DWord'; Value = 2 }
	)
	foreach ($s in $ntlmSettings) {
		Set-RegistryValue -Path $s.Path -Name $s.Name -Type $s.Type -Value $s.Value -SnapshotDir $snapshot
	}
	Write-Log -Level Info 'Standalone machine: NTLM deny-all restrictions applied.'
}

Write-Log -Level Info 'Local Policy: done.'
