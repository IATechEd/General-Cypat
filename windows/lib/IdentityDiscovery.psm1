function Get-ServiceTaskIdentityEvidence {
	# Discover every service/task identity before any account mutation. A partial
	# inventory is not evidence that an account is unused. Group task principals
	# are deliberately blocked: resolving a group SID does not identify its users.
	$identitySafetyVerified = $true
	$servicePrincipals = @()
	$perUserServices = 0
	$builtInGroupTasks = 0
	$interactiveTasks = 0
	$interactivePrincipals = @()
	try {
		$services = @(Get-ServiceInventory -ErrorAction Stop)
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
			# An Interactive-logon task runs only while its user is signed in and stores
			# no credentials, so it neither needs the account to stay enabled nor its
			# password to stay valid (Windows creates one per user for OneDrive and
			# SoftLanding). Password-storing logon types (Password, S4U,
			# InteractiveOrPassword, ServiceAccount) still bind to the account.
			if ($task.Principal -and -not [string]::IsNullOrWhiteSpace($task.Principal.UserId) -and [string]::IsNullOrWhiteSpace($task.Principal.GroupId) -and
				"$($task.Principal.LogonType)" -in @('Interactive', '3')) { $interactiveTasks++; $interactivePrincipals += $task.Principal.UserId; continue }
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
    $localPrefix = $null
	# Principals seen only on Interactive-logon tasks must still resolve to one user
	# account (an orphan or group SID stays unverified) but do not bind that user.
	$interactiveOnly = @($interactivePrincipals | Where-Object { $_ -notin $servicePrincipals } | Select-Object -Unique)
	foreach ($principal in (@($servicePrincipals) + $interactiveOnly)) {
		$identity = "$principal".Trim()
		$bindsAccount = $principal -notin $interactiveOnly
		# UPNs are user@domain, while NT account names are domain\user.
		if ($bindsAccount) { $serviceAccountNames += (($identity -split '@')[0] -split '\\')[-1] }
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
						if ($null -eq $localPrefix) {
                            # LocalAccounts is unavailable on domain controllers; domain
                            # identities still require the bounded CIM user lookup.
                            $localUsers = @()
                            try { $localUsers = @(if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) { Get-LocalUser -ErrorAction Stop }) } catch { }
                            $localPrefix = @($localUsers | ForEach-Object { "$($_.SID.Value)" -replace '-[0-9]+$', '' } | Select-Object -Unique)
                        }
                        if (($sid -replace '-[0-9]+$', '') -in $localPrefix) {
                            $resolvedUsers = @(Get-LocalUser -SID $sid -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ SID = $_.SID.Value } })
                        } else {
                            $resolvedUsers = @(Get-CimInstance -OperationTimeoutSec 15 -ClassName Win32_UserAccount -Filter "SID='$sid'" -ErrorAction Stop)
                        }
						$userSidChecks[$sid] = $resolvedUsers.Count -eq 1 -and "$($resolvedUsers[0].SID)" -eq $sid
					} catch { $userSidChecks[$sid] = $false }
				}
				if (-not $userSidChecks[$sid]) { throw "Identity '$identity' is not a uniquely verified user account." }
			}
			if ($bindsAccount) { $serviceAccountSids += $sid }
		} catch {
			$identitySafetyVerified = $false
			Write-Log -Level Warn "Could not resolve service/task principal '$identity': $($_.Exception.Message)"
		}
	}
	if ($perUserServices -or $builtInGroupTasks -or $interactiveTasks) { Write-Log -Level Info "Identity discovery: $perUserServices per-user service instance(s) and $builtInGroupTasks built-in-group task(s) do not bind to a fixed account ($interactiveTasks interactive-logon task(s) ignored)." }

	[pscustomobject]@{
		Verified = [bool]$identitySafetyVerified
		ServiceAccountSids = @($serviceAccountSids)
		ServiceAccountNames = @($serviceAccountNames)
		PerUserServiceCount = $perUserServices
		BuiltInGroupTaskCount = $builtInGroupTasks
	}
}
Export-ModuleMember -Function Get-ServiceTaskIdentityEvidence
