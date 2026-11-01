[CmdletBinding(SupportsShouldProcess)]
param()

# The snapshot (netsh export) and every rule cmdlet need the Windows Firewall service
# (mpssvc) and the Base Filtering Engine. Images plant mpssvc as Disabled, so start them
# first; the required-access preparation below follows immediately. A preview cannot start
# anything and cannot read rules while the service is down, so it reports that and stops.
$notRunning = @('BFE', 'mpssvc' | Where-Object { (Get-Service -Name $_ -ErrorAction SilentlyContinue).Status -ne 'Running' })
if ($notRunning.Count -gt 0 -and -not (Test-DryRun)) { Enable-RequiredService -Name $notRunning }
$firewallServicesUp = @('BFE', 'mpssvc' | Where-Object { (Get-Service -Name $_ -ErrorAction SilentlyContinue).Status -ne 'Running' }).Count -eq 0
if (-not $firewallServicesUp) {
	if (Test-DryRun) { Write-Log -Level Info 'Firewall: the Windows Firewall service is not running, so rules cannot be read in a preview; a real run starts it first.'; return }
	throw 'The Windows Firewall service (mpssvc/BFE) is not running and could not be started; firewall left unchanged. Review the service permissions/start configuration and retry.'
}

Write-Log -Level Info 'Firewall: capturing rollback snapshot.'
$null = Backup-CategoryState -Category Firewall


# Resolve the executable without treating arguments as part of the path.
# For unquoted paths, reject an earlier executable Windows could launch instead.
function Resolve-ServiceExecutable {
	param([Parameter(Mandatory)][string]$CommandLine)
	$command = [Environment]::ExpandEnvironmentVariables($CommandLine).Trim()
	if ($command.StartsWith('"')) {
		if ($command -notmatch '^"(?<exe>[^"\r\n]+\.exe)"(?:\s.*)?$') { throw 'Malformed quoted service command line.' }
		$exe = $Matches.exe
	} else {
		if ($command -notmatch '^(?<exe>[^"\r\n]+?\.exe)(?:\s.*)?$') { throw 'Cannot identify service executable.' }
		$exe = $Matches.exe
		foreach ($space in [regex]::Matches($exe, '\s+')) {
			$prefix = $exe.Substring(0, $space.Index)
			if (Test-Path -LiteralPath ($prefix + '.exe') -PathType Leaf) {
				throw "Ambiguous unquoted service path: $prefix.exe exists."
			}
		}
	}
	if ($exe -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\)' -or $exe -match '[%*?]' -or
		-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Service executable is not an existing absolute path: $exe" }
	return $exe
}

#
# Default-deny inbound must not cut off what the scenario needs: a critical
# service that's running but unreachable is still broken (e.g. "make sure
# we can share files" + LanmanServer critical). Existing allow rules are
# never disabled; this only (re)enables the standard rule group for each
# critical Windows service, and adds a program rule for third-party ones.
#
$requiredAccessReady = $true
$script:reportedBlockSets = @()
$critical = @($Scenario.CriticalServices)
if ($Scenario.RdpRequired) { $critical += 'TermService' }
$builtInGroups = @{
	LanmanServer = @{ Group = '@FirewallAPI.dll,-28502'; Label = 'File and Printer Sharing' }
	TermService  = @{ Group = '@FirewallAPI.dll,-28752'; Label = 'Remote Desktop' }
	W3SVC        = @{ DisplayGroup = 'World Wide Web Services (HTTP)'; Label = 'IIS HTTP' }
	FTPSVC       = @{ DisplayGroup = 'FTP Server'; Label = 'IIS FTP' }
	DNS          = @{ DisplayGroup = 'DNS Service'; Label = 'DNS Server' }
	sshd         = @{ Name = 'OpenSSH-Server-In-TCP'; Label = 'OpenSSH' }
	# Domain controller roles: the stock rule groups carry the LDAP/Kerberos/RPC/DHCP
	# ports, so default-deny inbound must keep them enabled.
	NTDS         = @{ DisplayGroup = 'Active Directory Domain Services'; Label = 'Active Directory Domain Services' }
	KDC          = @{ DisplayGroup = 'Kerberos Key Distribution Center'; Label = 'Kerberos KDC' }
	DHCPServer   = @{ DisplayGroup = 'DHCP Server'; Label = 'DHCP Server' }
}
foreach ($name in ($critical | Where-Object { $_ -and $_ -ne 'CSSClient' } | Select-Object -Unique)) {
	if ($builtInGroups.ContainsKey($name)) {
		$g = $builtInGroups[$name]
		$filter = @{ Direction = 'Inbound'; ErrorAction = 'Stop' }
		foreach ($k in 'Group', 'DisplayGroup', 'Name') { if ($g.ContainsKey($k)) { $filter[$k] = $g[$k] } }
		# The Remote Desktop group also contains the RDP *shadowing* rule, which lets one
		# session view or control another. It is not needed to reach RDP, so it is never
		# part of the required-access set (and is disabled below if it is on).
		$rules = @(Get-NetFirewallRule @filter | Where-Object { $_.Action -eq 'Allow' -and $_.Name -notmatch '(?i)shadow' -and $_.DisplayName -notmatch '(?i)shadow' })
		if ($rules.Count -eq 0) { throw "Critical service ${name}: no '$($g.Label)' inbound allow rules; firewall profiles left unchanged." }
		$disabled = @($rules | Where-Object { $_.Enabled -eq 'False' })
		if ($disabled.Count -gt 0) {
			if (-not $PSCmdlet.ShouldProcess("$($g.Label) firewall rules", 'Enable') -or (Test-DryRun)) { $requiredAccessReady = $false; continue }
			$disabled | Enable-NetFirewallRule -ErrorAction Stop
			Write-Log -Level Info "Critical service ${name}: enabled $($disabled.Count) '$($g.Label)' inbound rule(s)."
		}
		if (-not (Test-DryRun)) {
			$active = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name @($rules.Name) -ErrorAction Stop |
				Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' })
			if ($active.Count -eq 0) { throw "Critical service ${name}: no effective inbound allow rules; firewall profiles left unchanged." }
			# Service-group rules have protocol/port scopes; without a full
			# filter intersection analysis, any explicit block needs review.
			$blocks = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop |
				Where-Object { $_.Direction -eq 'Inbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block' })
			if ($blocks.Count -gt 0) {
				# A block that already applies on an enabled profile is not made worse by default-deny
				# (typically a Group Policy rule blocking RDP): report it and leave it alone. A block on a
				# profile that is currently OFF would take effect for the first time on activation, so that
				# still needs a human first.
				$enabledProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { "$($_.Enabled)" -eq 'True' } | ForEach-Object { "$($_.Name)" })
				$newlyEffective = @($blocks | Where-Object {
						$blockProfiles = if (-not $_.Profile -or "$($_.Profile)" -match 'Any|All|^0$') { @('Domain', 'Private', 'Public') } else { @("$($_.Profile)" -split ',\s*') }
						@($blockProfiles | Where-Object { $_ -notin $enabledProfiles }).Count -gt 0
					})
				if ($newlyEffective.Count -gt 0) { throw "Critical service ${name}: explicit inbound block rules require review before firewall activation." }
				$blockKey = (@($blocks | ForEach-Object { $_.Name }) | Sort-Object) -join '|'
				if ($script:reportedBlockSets -notcontains $blockKey) {
				$script:reportedBlockSets += $blockKey
				Write-Log -Level Warn "Critical service ${name}: $($blocks.Count) explicit inbound block rule(s) already apply on enabled profiles and are left unchanged ($((@($blocks | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', '))). If they block access the README needs (for example RDP), fix the policy that delivers them."
				}
			}
			$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
			if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.AllowLocalFirewallRules -eq 'False' -or $_.AllowInboundRules -eq 'False' }).Count -gt 0) {
				throw "Critical service ${name}: effective profile policy could not assure inbound allow rules."
			}
		}
		continue
	}
	# Never trust a display-name match: it may be disabled, stale, or scoped
	# to a different program/profile. Install a fresh, fully specified rule.
	try {
		$serviceName = $name -replace "'", "''"
		$svc = Get-ServiceInventory -Name $name -ErrorAction Stop
		if (-not $svc -or -not $svc.PathName) { throw 'Service or executable path is missing.' }
		$exe = Resolve-ServiceExecutable -CommandLine $svc.PathName
		if ($exe -match '(?i)\\svchost\.exe$') { throw 'Shared service host requires a service-specific rule; configure it manually.' }
		$ruleName = "Critical service: $name"
		if ($PSCmdlet.ShouldProcess($ruleName, "Allow inbound for $exe") -and -not (Test-DryRun)) {
			# Explicit block rules override program allows. Conservatively stop if
			# any active block could apply to this executable (including Any).
			$blocks = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop |
				Where-Object { $_.Direction -eq 'Inbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block' })
			$applicationFilters = @{}
            foreach ($filter in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction Stop)) {
                if ($filter.InstanceID) { $applicationFilters[$filter.InstanceID] = $filter }
                if ($filter.Name) { $applicationFilters[$filter.Name] = $filter }
            }
            foreach ($block in $blocks) {
				$app = $applicationFilters[$block.Name]
                if (-not $app -and $block.InstanceID) { $app = $applicationFilters[$block.InstanceID] }
				if (-not $app.Program -or $app.Program -eq 'Any' -or
					[Environment]::ExpandEnvironmentVariables($app.Program) -eq $exe) {
					throw "An active inbound block rule may override required access: $($block.Name)"
				}
			}
			$id = 'Cypat-RequiredService-' + [guid]::NewGuid().ToString()
			New-NetFirewallRule -Name $id -DisplayName $ruleName -Direction Inbound -Program $exe `
				-Action Allow -Enabled True -Profile Any -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
			$active = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $id -ErrorAction Stop |
				Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' -and $_.Profile -eq 'Any' })
			if ($active.Count -ne 1) { throw 'Required allow rule is not effective in the active policy.' }
			$app = $active[0] | Get-NetFirewallApplicationFilter -ErrorAction Stop
			if ($app.Program -ne $exe) { throw 'Active allow rule program does not match the service executable.' }
			$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
			if ($profiles.Count -ne 3) { throw 'Could not verify all three active firewall profiles.' }
			if ($profiles | Where-Object { $_.AllowLocalFirewallRules -eq 'False' -or $_.AllowInboundRules -eq 'False' }) {
				throw 'Active firewall policy disallows local or inbound allow rules.'
			}
			# Replace only our earlier generated rules, after the replacement is
			# effective. Keep unrelated rules even if their display names match.
			$previous = @(Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName $ruleName -ErrorAction SilentlyContinue |
				Where-Object { $_.Name -like 'Cypat-RequiredService-*' -and $_.Name -ne $id })
			if ($previous.Count -gt 0) { $previous | Remove-NetFirewallRule -ErrorAction Stop }
			Write-Log -Level Info "Critical service ${name}: prepared inbound allow rule for $exe."
		} else { $requiredAccessReady = $false }
	} catch {
		throw "Required access for '$name' cannot be assured; firewall profiles left unchanged. $($_.Exception.Message)"
	}
}

if (-not $requiredAccessReady) {
	Write-Log -Level Warn 'Required access was not prepared: leaving firewall profiles unchanged.'
	return
}

if ($PSCmdlet.ShouldProcess('Windows Defender Firewall', 'Enable all profiles, block inbound, allow outbound, enable logging') -and -not (Test-DryRun)) {
	# Starting the firewall can immediately enforce an existing blocking
	# policy. Do so only after snapshot and required-access preparation.
	Enable-RequiredService -Name BFE, mpssvc
	Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True `
		-DefaultInboundAction Block -DefaultOutboundAction Allow `
		-NotifyOnListen False -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384 -ErrorAction Stop

	foreach ($profileName in 'Domain', 'Private', 'Public') {
		$logPath = "%SystemRoot%\System32\logfiles\firewall\$($profileName.ToLower())fw.log"
		Set-NetFirewallProfile -Profile $profileName -LogFileName $logPath -ErrorAction Stop
	}
	Write-Log -Level Info 'Firewall profiles hardened (default deny inbound / allow outbound, logging enabled).'


    # The category snapshot covers rollback; never enable this as an allow rule.
    try {
        $shadow = Get-NetFirewallRule -Name RemoteDesktop-Shadow-In-TCP -ErrorAction Stop
        if ($shadow.Enabled -ne 'True' -or $shadow.Action -ne 'Block') {
            Set-NetFirewallRule -Name RemoteDesktop-Shadow-In-TCP -Enabled True -Action Block -ErrorAction Stop
            $shadow = Get-NetFirewallRule -Name RemoteDesktop-Shadow-In-TCP -ErrorAction Stop
            if ($shadow.Enabled -ne 'True' -or $shadow.Action -ne 'Block') { throw 'Shadow block verification failed' }
        }
        Write-Log -Level Info 'Stock Remote Desktop shadowing firewall rule enabled with Action Block; verified.'
    } catch { Write-Log -Level Warn "Could not block stock RDP shadowing: $($_.Exception.Message)" }

}


function Test-CustomRdpShadowRule {
	param($Rule)
	$text = "$($Rule.Name) $($Rule.DisplayName) $($Rule.Description)"
	return ($Rule.Enabled -eq 'True' -and $Rule.Direction -eq 'Inbound' -and $Rule.Action -eq 'Allow' -and
		$Rule.Group -ne '@FirewallAPI.dll,-28752' -and $Rule.Group -ne 'Remote Desktop' -and
		$Rule.DisplayGroup -ne 'Remote Desktop' -and $text -match '(?i)shadow' -and $text -match '(?i)(rdp|remote desktop|termsrv|mstsc)')
}
$customShadow = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop | Where-Object { Test-CustomRdpShadowRule $_ })
if ($customShadow.Count) {
	$question = "Disable $($customShadow.Count) custom RDP shadowing allow rule(s)"
	Write-Log -Level Warn "$question - review required."
	if (-not (Test-DryRun) -and -not (Test-Unattended) -and (Confirm-Action $question) -and $PSCmdlet.ShouldProcess('Windows Defender Firewall', $question)) {
		try {
			$customShadow | Disable-NetFirewallRule -ErrorAction Stop
			foreach ($rule in $customShadow) {
				$actual = @(Get-NetFirewallRule -Name $rule.Name -ErrorAction Stop)
				if ($actual.Count -ne 1 -or $actual[0].Enabled -ne 'False') { throw "Rule disable verification failed: $($rule.Name)" }
			}
			Write-Log -Level Info "$question - verified."
		} catch { Write-Log -Level Warn "$question failed: $($_.Exception.Message)" }
	}
}

# Report: third-party programs listening for connections. Inbound is now
# default-deny, so if the README needs one of these reachable, add its
# service to CriticalServices in cnf\scenario.psd1 and re-run Firewall.
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique | ForEach-Object {
	$proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
	if ($proc.Path -and $proc.Path -notlike "$env:windir\*" -and $proc.Path -notmatch '(?i)\\(CyberPatriot|aeacus)\\') {
		Write-Log -Level Warn "Listening, now subject to default-deny: port $($_.LocalPort) by $($proc.ProcessName) ($($proc.Path)) - allow it if the README needs it."
	}
}

Write-Log -Level Info 'Firewall: done.'
