[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Local Policy: capturing rollback snapshot.'
$snapshot = Backup-CategoryState -Category LocalPolicy

$isDomainJoined = $null
$isDomainController = $false
try {
	$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
	$isDomainJoined = $cs.PartOfDomain
	# DomainRole 4/5 = backup/primary domain controller
	$isDomainController = $cs.DomainRole -ge 4
} catch {
	Write-Log -Level Warn "Could not determine domain-join status ($($_.Exception.Message)); domain-sensitive changes will be skipped."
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
#
# Never lock out the people running this. A new maximum password age
# instantly expires any password older than it - including the primary
# account's (images are built years before the round), and on a domain
# controller net accounts changes the *domain* policy. Protected accounts
# (you, the README's "(you)", the auto-login user) whose password is already
# past the new maximum are set to "password never expires".
#
# Discover every service/task identity before any account mutation. A partial
# inventory is not evidence that an account is unused. Group task principals
# are deliberately blocked: resolving a group SID does not identify its users.
$identitySafetyVerified = $true
$servicePrincipals = @()
try {
	$services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
	$tasks = @(Get-ScheduledTask -ErrorAction Stop)
	$missingServices = @()
	$missingTasks = @()
	foreach ($service in $services) {
		if ([string]::IsNullOrWhiteSpace($service.StartName)) { $missingServices += "$($service.Name)"; continue }
		$servicePrincipals += $service.StartName
	}
	foreach ($task in $tasks) {
		if (-not $task.Principal -or [string]::IsNullOrWhiteSpace($task.Principal.UserId) -or "$($task.Principal.LogonType)" -in @('Group', '4') -or -not [string]::IsNullOrWhiteSpace($task.Principal.GroupId)) { $missingTasks += "$($task.TaskPath)$($task.TaskName)"; continue }
		$servicePrincipals += $task.Principal.UserId
	}
	if ($missingServices.Count -or $missingTasks.Count) {
		$identitySafetyVerified = $false
		if ($missingServices.Count) { Write-Log -Level Warn "Service identities unavailable: $($missingServices.Count); examples: $(($missingServices | Select-Object -First 3) -join ', '). Review before account changes." }
		if ($missingTasks.Count) { Write-Log -Level Warn "Tasks with unverified individual identities: $($missingTasks.Count); examples: $(($missingTasks | Select-Object -First 3) -join ', '). Group principals need review." }
	}
} catch {
	$identitySafetyVerified = $false
	Write-Log -Level Warn "Service/task discovery incomplete: $($_.Exception.Message)"
}
$serviceAccountSids = @()
$serviceAccountNames = @()
$userSidChecks = @{}
foreach ($principal in $servicePrincipals) {
	$identity = "$principal".Trim()
	# UPNs are user@domain, while NT account names are domain\user.
	$serviceAccountNames += (($identity -split '@')[0] -split '\\')[-1]
	try {
		$sid = switch -Regex ($identity) {
			'^(LocalSystem|SYSTEM|NT AUTHORITY\\SYSTEM)$' { 'S-1-5-18'; break }
			'^(LocalService|LOCAL SERVICE|NT AUTHORITY\\LOCAL SERVICE)$' { 'S-1-5-19'; break }
			'^(NetworkService|NETWORK SERVICE|NT AUTHORITY\\NETWORK SERVICE)$' { 'S-1-5-20'; break }
			'^S-1-\d+(?:-\d+)+$' { $identity; break }
			default {
				$localName = $identity -replace '^\.\\', ''
				if ($env:COMPUTERNAME -and $identity.StartsWith("$env:COMPUTERNAME\", [StringComparison]::OrdinalIgnoreCase)) { $localName = ($identity -split '\\', 2)[1] }
				if ($localName -notmatch '[@\\]') {
					$account = Get-LocalUser -Name $localName -ErrorAction Stop
					if (-not $account.SID.Value) { throw "No SID for '$identity'." }
					$account.SID.Value
				} else {
					([Security.Principal.NTAccount]$identity).Translate([Security.Principal.SecurityIdentifier]).Value
				}
			}
		}
		if (-not $sid) { throw "No SID for '$identity'." }
		# A SID can identify a group or an orphaned account. Only the three
		# passwordless Windows service principals are exempt from user lookup.
		if ($sid -notin @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
			if (-not $userSidChecks.ContainsKey($sid)) {
				try {
					$resolvedUsers = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "SID='$sid'" -ErrorAction Stop)
					$userSidChecks[$sid] = $resolvedUsers.Count -eq 1 -and "$($resolvedUsers[0].SID)" -eq $sid
				} catch { $userSidChecks[$sid] = $false }
			}
			if (-not $userSidChecks[$sid]) { throw "Identity '$identity' is not a uniquely verified user account." }
		}
		$serviceAccountSids += $sid
	} catch {
		$identitySafetyVerified = $false
		Write-Log -Level Warn "Could not resolve service/task principal '$identity': $($_.Exception.Message)"
	}
}
# A machine-wide age limit can expire service passwords even when Accounts
# correctly leaves their flags alone. Only a positively verified non-expiring
# local identity (or a well-known passwordless service identity) is safe.
$canApplyMaxPasswordAge = $identitySafetyVerified
foreach ($sid in @($serviceAccountSids | Select-Object -Unique)) {
	if ($sid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) { continue }
	try {
		$accounts = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "SID='$sid'" -ErrorAction Stop)
		if ($accounts.Count -ne 1 -or $accounts[0].LocalAccount -isnot [bool] -or $accounts[0].LocalAccount -ne $true -or
			$accounts[0].PasswordExpires -isnot [bool] -or $accounts[0].PasswordExpires) {
			throw "Expiry exemption is unverified for '$sid'."
		}
	} catch {
		$canApplyMaxPasswordAge = $false
		Write-Log -Level Warn "Service/task password expiry safety: $($_.Exception.Message)"
	}
}
if (-not $canApplyMaxPasswordAge) {
	Write-Log -Level Warn 'Skipped maximum password age: service/task accounts could expire or their expiry safety could not be verified.'
}

$maxAgeDays = 90
$readmeText = Get-ScenarioReadmeText -NoOpen
$winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
$protectedNames = @(@($env:USERNAME, $winlogon.DefaultUserName, $(if ($readmeText) { (ConvertFrom-ReadmeText -Text $readmeText).You })) |
		Where-Object { $_ } | Select-Object -Unique)
$canApplyAccountPolicy = $null -ne $isDomainJoined -and $protectedNames.Count -gt 0
foreach ($name in $protectedNames) {
	$local = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
	if ($local) {
		if (-not $local.PasswordLastSet) { $canApplyAccountPolicy = $false; Write-Log -Level Warn "Could not verify password age for primary account '$name'."; continue }
		if ($local.PasswordLastSet -and $local.PasswordLastSet -lt (Get-Date).AddDays(-$maxAgeDays)) {
			if (-not $PSCmdlet.ShouldProcess($name, 'Password never expires (would be expired by the new policy)')) { $canApplyAccountPolicy = $false; continue }
			try {
				Set-LocalUser -Name $name -PasswordNeverExpires $true -ErrorAction Stop
				Write-Log -Level Warn "'$name' has a password older than $maxAgeDays days - set it to never expire before applying the policy."
			} catch { $canApplyAccountPolicy = $false; Write-Log -Level Warn "Could not protect '$name' from expiry: $($_.Exception.Message)" }
		}
		continue
	}
	if ($isDomainJoined) {
		try {
			$found = ([adsisearcher]"(&(objectCategory=person)(sAMAccountName=$name))").FindOne()
			if (-not $found) { $canApplyAccountPolicy = $false; Write-Log -Level Warn "Could not resolve protected account '$name'."; continue }
			$entry = $found.GetDirectoryEntry()
			$uac = [int]$entry.Properties['userAccountControl'].Value
			$lastSet = [DateTime]::FromFileTimeUtc($found.Properties['pwdlastset'][0])
			$neverExpires = ($uac -band 0x10000) -ne 0
			if (-not $neverExpires -and $lastSet -lt (Get-Date).ToUniversalTime().AddDays(-$maxAgeDays)) {
				if (-not $PSCmdlet.ShouldProcess("domain account $name", 'Password never expires (would be expired by the new policy)')) { $canApplyAccountPolicy = $false; continue }
				$entry.Properties['userAccountControl'].Value = $uac -bor 0x10000
				$entry.CommitChanges()
				Write-Log -Level Warn "Domain account '$name' (you / primary account) has a password older than $maxAgeDays days - set it to never expire so the new policy doesn't lock you out."
			}
		} catch { $canApplyAccountPolicy = $false; Write-Log -Level Warn "Could not check domain account '$name' for expiry: $($_.Exception.Message)" }
	} else { $canApplyAccountPolicy = $false; Write-Log -Level Warn "Could not resolve protected account '$name'." }
}
if (-not $canApplyAccountPolicy) {
	Write-Log -Level Warn 'Skipped password/lockout baseline: unable to verify protection for all primary accounts or determine domain status.'
} elseif ($PSCmdlet.ShouldProcess('Account policy', 'Apply password/lockout baseline')) {
	# Omitting /maxpwage preserves the existing age limit; never substitute a guess.
	if ($canApplyMaxPasswordAge) {
		net accounts /minpwlen:14 /maxpwage:90 /minpwage:5 /uniquepw:24 | Out-Null
	} else {
		net accounts /minpwlen:14 /minpwage:5 /uniquepw:24 | Out-Null
	}
	if ($LASTEXITCODE -ne 0) { throw "Could not apply password policy (net accounts exit $LASTEXITCODE)." }
	net accounts /lockoutthreshold:10 /lockoutduration:30 /lockoutwindow:30 | Out-Null
	if ($LASTEXITCODE -ne 0) { throw "Could not apply lockout policy (net accounts exit $LASTEXITCODE)." }
	Write-Log -Level Info 'Password and lockout policy applied.'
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
	$currentRights = Read-PrivilegeRights -InfPath (Join-Path $snapshot 'secedit.inf')
	foreach ($right in $userRights.Changes.Keys) {
		Write-Log -Level Warn "User right ${right}: current [$(@($currentRights[$right]) -join ', ')] -> proposed [$(@($userRights.Changes[$right]) -join ', ')]."
	}
	Write-Log -Level Warn 'Review these changes for service and domain dependencies before applying.'
	if (-not (Confirm-Action 'Apply the proposed user-rights changes? They may affect server roles and services')) {
		$userRights.Changes.Clear()
		Write-Log -Level Warn 'User-rights changes skipped; password policy changes remain selected.'
	}
}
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
		Write-Log -Level Info $(if ($privilegeSection) { 'Password complexity enabled, reversible encryption disabled, and approved user-rights changes applied.' } else { 'Password complexity enabled and reversible encryption disabled; user-rights changes were not applied.' })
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
		if ($privilegeSection) {
			$leftover = Get-UserRightsPlan -Current (Read-PrivilegeRights -InfPath $verify) -ServiceAccounts $serviceAccounts
			if ($leftover.Changes.Count -gt 0) {
				Write-Log -Level Warn "Verify: user rights still off-baseline after apply: $($leftover.Changes.Keys -join ', ')"
			} else {
				Write-Log -Level Info 'Verify: user rights match baseline.'
			}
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
if ($null -eq $isDomainJoined -or $isDomainJoined) {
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
