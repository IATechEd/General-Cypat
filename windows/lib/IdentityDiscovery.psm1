function Get-ServiceTaskIdentityEvidence {
	# Discover every service/task identity before any account mutation. A partial
	# inventory is not evidence that an account is unused. Group task principals
	# are deliberately blocked: resolving a group SID does not identify its users.
	$identitySafetyVerified = $true
	$servicePrincipals = @()
	$perUserServices = 0
	$builtInGroupTasks = 0
	try {
		$services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
		$tasks = @(Get-ScheduledTask -ErrorAction Stop)
		$missingServices = @()
		$missingTasks = @()
		foreach ($service in $services) {
			if ([string]::IsNullOrWhiteSpace($service.StartName)) {
				# Windows 10/11 per-user service instances (<Template>_<hex LUID>) have no
				# StartName: they run as whoever is logged on, not as a fixed account.
				# Accept one only when its template service key carries the
				# SERVICE_USER_SERVICE flag (0x40); anything else stays unresolved.
				$templateName = $service.Name -replace '_[0-9a-f]{4,8}$', ''
				$templateType = $null
				if ($templateName -ne $service.Name) {
					$templateType = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$templateName" -Name Type -ErrorAction SilentlyContinue).Type
				}
				if ($null -ne $templateType -and (([int]$templateType -band 0x40) -eq 0x40)) { $perUserServices++; continue }
				$missingServices += "$($service.Name)"; continue
			}
			$servicePrincipals += $service.StartName
		}
		foreach ($task in $tasks) {
			# A task that runs as a well-known built-in group (Users, INTERACTIVE, ...)
			# does not depend on any one account existing; unlisted or custom groups,
			# and blank principals, still block account changes.
			if ($task.Principal -and [string]::IsNullOrWhiteSpace($task.Principal.UserId) -and "$($task.Principal.LogonType)" -in @('Group', '4') -and
				"$($task.Principal.GroupId)" -in @('Administrators', 'Users', 'Authenticated Users', 'Everyone', 'INTERACTIVE', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-4')) { $builtInGroupTasks++; continue }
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
				# Virtual service identities (NT SERVICE\<svc>, IIS APPPOOL\<pool>, Window Manager\*,
				# Font Driver Host\*, NT VIRTUAL MACHINE\*) are per-service SIDs, never local user accounts.
				'^(NT SERVICE|IIS APPPOOL|Window Manager|Font Driver Host|NT VIRTUAL MACHINE)\\[^\\]+$' { 'S-1-5-80'; break }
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
			if ($sid -notin @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-80')) {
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
	if ($perUserServices -or $builtInGroupTasks) { Write-Log -Level Info "Identity discovery: $perUserServices per-user service instance(s) and $builtInGroupTasks built-in-group task(s) do not bind to a fixed account." }

	[pscustomobject]@{
		Verified = [bool]$identitySafetyVerified
		ServiceAccountSids = @($serviceAccountSids)
		ServiceAccountNames = @($serviceAccountNames)
		PerUserServiceCount = $perUserServices
		BuiltInGroupTaskCount = $builtInGroupTasks
	}
}
Export-ModuleMember -Function Get-ServiceTaskIdentityEvidence
