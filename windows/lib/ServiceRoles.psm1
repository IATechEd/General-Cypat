#
# Service-first workflow: detect which server roles/services this machine has,
# let the user pick the ones the README says are required, and turn that pick
# into protections for this run. Nothing here changes the system; it only
# reads services and builds the in-memory scenario. The README is never read.
#
# Each catalog entry lists:
#   Primary    the service that IS the role (it gets the full critical-service
#              treatment: kept running, firewall access, never disabled)
#   Companions services the role needs that are not SCM dependencies
#   Patterns   wildcard service names for roles whose service name varies
# The dependency closure of every selected service is computed at runtime
# from the live service database, so nobody has to remember it.
#
function Get-ServiceRoleCatalog {
	@(
		[pscustomobject]@{ Id = 'iis'; Name = 'IIS web server'; Primary = @('W3SVC'); Companions = @('WAS', 'AppHostSvc', 'WMSVC', 'IISADMIN'); Patterns = @(); Rdp = $false
			Checklist = @('Confirm directory browsing is off: appcmd list config "<site>/" /section:directoryBrowse',
				'Check IIS Manager: app pool identities, HTTPS bindings, request filtering, extra or default sites.',
				'Review the site folders for planted scripts (web shells) and unauthorized files.',
				'Open the site in a browser to confirm it still serves pages.') }
		[pscustomobject]@{ Id = 'ftp'; Name = 'IIS FTP server'; Primary = @('FTPSVC'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('Confirm anonymous FTP is off and the site needs SSL if the README says so.', 'Check the FTP site home directory and authorization rules.') }
		[pscustomobject]@{ Id = 'smb'; Name = 'SMB file share'; Primary = @('LanmanServer'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('Get-SmbShare / Get-SmbShareAccess <share>: only the shares the README names, no Everyone write.',
				'Check the NTFS ACL of the shared folder (icacls <path>): only the groups the README allows may write.',
				'Hidden shares (name ending in $) other than C$, ADMIN$, IPC$ are suspicious.',
				'Connect to the share from another account to confirm it is still reachable.') }
		[pscustomobject]@{ Id = 'rdp'; Name = 'Remote Desktop (RDP)'; Primary = @('TermService'); Companions = @('SessionEnv', 'UmRdpService'); Patterns = @(); Rdp = $true
			Checklist = @('Remote Desktop Users should list only the accounts the README authorizes.',
				'Confirm NLA is on and RDP still accepts a connection (test from another session if you can).') }
		[pscustomobject]@{ Id = 'dns'; Name = 'DNS server'; Primary = @('DNS'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('Zone transfers restricted, recursion off unless needed, dynamic updates secure only.') }
		[pscustomobject]@{ Id = 'dhcp'; Name = 'DHCP server'; Primary = @('DHCPServer'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('Check scopes and options for rogue settings; confirm the server is authorized.') }
		[pscustomobject]@{ Id = 'adds'; Name = 'Active Directory domain controller'; Primary = @('NTDS'); Companions = @('Kdc', 'Netlogon', 'ADWS', 'DFSR', 'DNS'); Patterns = @(); Rdp = $false
			Checklist = @('Run PingCastle or Purple Knight for domain findings.', 'Review Domain Admins, Enterprise Admins and Schema Admins membership.',
				'Check password policy and Kerberos settings (GPO), and stale or unconstrained-delegation accounts.') }
		[pscustomobject]@{ Id = 'sql'; Name = 'SQL Server'; Primary = @(); Companions = @(); Patterns = @('MSSQLSERVER', 'MSSQL$*'); Rdp = $false
			Checklist = @('sa account disabled or strong password; remove BUILTIN\Users logins; xp_cmdshell off.') }
		[pscustomobject]@{ Id = 'apache'; Name = 'Apache web server'; Primary = @(); Companions = @(); Patterns = @('Apache*'); Rdp = $false
			Checklist = @('Check httpd.conf: Options -Indexes, ServerTokens Prod, no default pages or extra vhosts.') }
		[pscustomobject]@{ Id = 'mysql'; Name = 'MySQL / MariaDB'; Primary = @(); Companions = @(); Patterns = @('MySQL*', 'MariaDB*'); Rdp = $false
			Checklist = @('Root password set, anonymous users removed, remote root login off, bind-address local.') }
		[pscustomobject]@{ Id = 'filezilla'; Name = 'FileZilla Server'; Primary = @(); Companions = @(); Patterns = @('filezilla*'); Rdp = $false
			Checklist = @('Anonymous login off, TLS required, only the README-authorized users and folders.') }
		[pscustomobject]@{ Id = 'ssh'; Name = 'OpenSSH server'; Primary = @('sshd'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('sshd_config: PermitRootLogin no, PasswordAuthentication per README, no empty passwords.') }
		[pscustomobject]@{ Id = 'winrm'; Name = 'WinRM (remote management)'; Primary = @('WinRM'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('Remote Management Users should list only authorized accounts; HTTPS listener preferred.') }
		[pscustomobject]@{ Id = 'print'; Name = 'Print server (Spooler)'; Primary = @('Spooler'); Companions = @(); Patterns = @(); Rdp = $false
			Checklist = @('Only keep the spooler if printing is required; check shared printers.') }
	)
}

# Direct dependencies of one service. The scriptblock is injectable for tests.
function Get-DirectServiceDependency {
	param([string]$Name)
	$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
	if (-not $svc) { return @() }
	return @($svc.ServicesDependedOn | ForEach-Object { $_.Name })
}

# Every service the roots need, direct or indirect (roots excluded).
# A visited set makes dependency cycles harmless.
function Get-ServiceDependencyClosure {
	param(
		[string[]]$Roots,
		[scriptblock]$GetDependencies = { param($n) Get-DirectServiceDependency -Name $n }
	)
	$visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
	$rootSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
	$queue = New-Object System.Collections.Generic.Queue[string]
	foreach ($r in @($Roots | Where-Object { $_ })) { [void]$rootSet.Add($r); if ($visited.Add($r)) { $queue.Enqueue($r) } }
	$closure = @()
	while ($queue.Count -gt 0) {
		$current = $queue.Dequeue()
		foreach ($dep in @(& $GetDependencies $current)) {
			if ($dep -and $visited.Add($dep)) {
				$queue.Enqueue($dep)
				if (-not $rootSet.Contains($dep)) { $closure += $dep }
			}
		}
	}
	return @($closure)
}

# Which catalog roles exist on this machine. $ServiceNames is injectable.
function Get-DetectedServiceRole {
	param(
		[string[]]$ServiceNames = @(Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }),
		[scriptblock]$GetStatus = { param($n) $s = Get-Service -Name $n -ErrorAction SilentlyContinue; if ($s) { [string]$s.Status } else { '' } }
	)
	$have = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
	foreach ($n in $ServiceNames) { [void]$have.Add($n) }
	$found = @()
	foreach ($role in Get-ServiceRoleCatalog) {
		$primary = @()
		foreach ($p in $role.Primary) { if ($have.Contains($p)) { $primary += $p } }
		foreach ($pattern in $role.Patterns) { foreach ($n in $ServiceNames) { if ($n -like $pattern -and $primary -notcontains $n) { $primary += $n } } }
		if ($primary.Count -eq 0) { continue }
		$companions = @($role.Companions | Where-Object { $have.Contains($_) })
		$status = (@($primary | ForEach-Object { '{0}={1}' -f $_, (& $GetStatus $_) })) -join ', '
		$found += [pscustomobject]@{
			Id = $role.Id; Name = $role.Name; Primary = @($primary); Companions = @($companions)
			Status = $status; Rdp = $role.Rdp; Checklist = @($role.Checklist)
		}
	}
	return @($found)
}

# Numbered picker. $ReadInput is injectable. Returns the chosen role objects.
function Select-ServiceRole {
	param(
		[object[]]$Roles,
		[scriptblock]$ReadInput = { param($prompt) Read-Host $prompt }
	)
	$Roles = @($Roles)
	if ($Roles.Count -eq 0) { return @() }
	Write-Host "`nServer roles/services found on this machine:`n"
	for ($i = 0; $i -lt $Roles.Count; $i++) {
		Write-Host ('  [{0}] {1}  ({2})' -f ($i + 1), $Roles[$i].Name, $Roles[$i].Status)
	}
	Write-Host ''
	while ($true) {
		$answer = [string](& $ReadInput "Which does the README say are REQUIRED? numbers comma-separated, 'all', or 'none'")
		$answer = $answer.Trim()
		if ($answer -match '^(none|n|)$') { return @() }
		if ($answer -eq 'all') { return $Roles }
		$indexes = @()
		$bad = $false
		foreach ($token in ($answer -split '[,\s]+' | Where-Object { $_ })) {
			if ($token -match '^\d+$' -and [int]$token -ge 1 -and [int]$token -le $Roles.Count) { if ($indexes -notcontains ([int]$token - 1)) { $indexes += ([int]$token - 1) } }
			else { $bad = $true }
		}
		if (-not $bad -and $indexes.Count -gt 0) { return @($indexes | ForEach-Object { $Roles[$_] }) }
		Write-Host "  '$answer' is not valid - use numbers from the list, 'all' or 'none'."
	}
}

# For anything the catalog does not know: search installed services by part of
# the name or display name and mark them required. Returns role-like objects.
function Select-OtherService {
	param(
		[object[]]$Services = @(Get-Service -ErrorAction SilentlyContinue),
		[scriptblock]$ReadInput = { param($prompt) Read-Host $prompt }
	)
	$chosen = @()
	while ($true) {
		$term = ([string](& $ReadInput "Another required service not listed above? type part of its name or display name (blank = done)")).Trim()
		if (-not $term) { break }
		$hits = @($Services | Where-Object { $_.Name -like "*$term*" -or $_.DisplayName -like "*$term*" } | Select-Object -First 15)
		if ($hits.Count -eq 0) { Write-Host "  No service matches '$term'."; continue }
		for ($i = 0; $i -lt $hits.Count; $i++) { Write-Host ('  [{0}] {1}  ({2}, {3})' -f ($i + 1), $hits[$i].DisplayName, $hits[$i].Name, $hits[$i].Status) }
		$n = ([string](& $ReadInput 'Number to mark required (blank = none of these)')).Trim()
		if ($n -match '^\d+$' -and [int]$n -ge 1 -and [int]$n -le $hits.Count) {
			$h = $hits[[int]$n - 1]
			$chosen += [pscustomobject]@{ Id = 'other'; Name = "Other: $($h.DisplayName)"; Primary = @($h.Name); Companions = @(); Status = "$($h.Name)=$($h.Status)"; Rdp = $false
				Checklist = @("Confirm '$($h.DisplayName)' still runs and is reachable; review its accounts, config and any firewall rule.") }
		}
	}
	return @($chosen)
}

# Merge chosen roles into the scenario (in memory only; scenario.psd1 is never
# rewritten). Primary services become CriticalServices (full treatment);
# companions and the dependency closure become ProtectedServices (never
# disabled, but they do not get firewall rules or forced startup types).
function Add-ServiceRoleProtection {
	param(
		[Parameter(Mandatory)][hashtable]$Scenario,
		[object[]]$Roles,
		[scriptblock]$GetDependencies = { param($n) Get-DirectServiceDependency -Name $n }
	)
	$Roles = @($Roles)
	$primary = @($Roles | ForEach-Object { $_.Primary } | Where-Object { $_ })
	$companions = @($Roles | ForEach-Object { $_.Companions } | Where-Object { $_ })
	$closure = @(Get-ServiceDependencyClosure -Roots @($primary + $companions) -GetDependencies $GetDependencies)
	$Scenario.CriticalServices = @(@($Scenario.CriticalServices) + $primary | Where-Object { $_ } | Select-Object -Unique)
	$existing = @($Scenario.ProtectedServices)
	$Scenario.ProtectedServices = @($existing + $companions + $closure | Where-Object { $_ } | Select-Object -Unique)
	if (@($Roles | Where-Object { $_.Rdp }).Count -gt 0) { $Scenario.RdpRequired = $true }
	return $Scenario
}

Export-ModuleMember -Function Get-ServiceRoleCatalog, Get-DirectServiceDependency, Get-ServiceDependencyClosure, Get-DetectedServiceRole, Select-ServiceRole, Select-OtherService, Add-ServiceRoleProtection
