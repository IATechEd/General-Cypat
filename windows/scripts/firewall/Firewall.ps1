[CmdletBinding(SupportsShouldProcess)]
param()

Enable-RequiredService -Name BFE, mpssvc
Write-Log -Level Info 'Firewall: capturing rollback snapshot.'
$null = Backup-CategoryState -Category Firewall

if ($PSCmdlet.ShouldProcess('Windows Defender Firewall', 'Enable all profiles, block inbound, allow outbound, enable logging')) {
	Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True `
		-DefaultInboundAction Block -DefaultOutboundAction Allow `
		-NotifyOnListen False -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384

	foreach ($profileName in 'Domain', 'Private', 'Public') {
		$logPath = "%SystemRoot%\System32\logfiles\firewall\$($profileName.ToLower())fw.log"
		Set-NetFirewallProfile -Profile $profileName -LogFileName $logPath
	}
	Write-Log -Level Info 'Firewall profiles hardened (default deny inbound / allow outbound, logging enabled).'
}

#
# Default-deny inbound must not cut off what the scenario needs: a critical
# service that's running but unreachable is still broken (e.g. "make sure
# we can share files" + LanmanServer critical). Existing allow rules are
# never disabled; this only (re)enables the standard rule group for each
# critical Windows service, and adds a program rule for third-party ones.
#
$critical = @($Scenario.CriticalServices)
if ($Scenario.RdpRequired) { $critical += 'TermService' }
$builtInGroups = @{
	LanmanServer = @{ Group = '@FirewallAPI.dll,-28502'; Label = 'File and Printer Sharing' }
	TermService  = @{ Group = '@FirewallAPI.dll,-28752'; Label = 'Remote Desktop' }
	W3SVC        = @{ DisplayGroup = 'World Wide Web Services (HTTP)'; Label = 'IIS HTTP' }
	FTPSVC       = @{ DisplayGroup = 'FTP Server'; Label = 'IIS FTP' }
	DNS          = @{ DisplayGroup = 'DNS Service'; Label = 'DNS Server' }
	sshd         = @{ Name = 'OpenSSH-Server-In-TCP'; Label = 'OpenSSH' }
}
foreach ($name in ($critical | Where-Object { $_ -ne 'CSSClient' } | Select-Object -Unique)) {
	if ($builtInGroups.ContainsKey($name)) {
		$g = $builtInGroups[$name]
		$filter = @{ Direction = 'Inbound'; ErrorAction = 'SilentlyContinue' }
		foreach ($k in 'Group', 'DisplayGroup', 'Name') { if ($g.ContainsKey($k)) { $filter[$k] = $g[$k] } }
		$rules = @(Get-NetFirewallRule @filter)
		if ($rules.Count -eq 0) { Write-Log -Level Warn "Critical service ${name}: no '$($g.Label)' firewall rules found - allow its port by hand."; continue }
		$disabled = @($rules | Where-Object { $_.Enabled -eq 'False' })
		if ($disabled.Count -gt 0 -and $PSCmdlet.ShouldProcess("$($g.Label) firewall rules", 'Enable')) {
			$disabled | Enable-NetFirewallRule
			Write-Log -Level Info "Critical service ${name}: enabled $($disabled.Count) '$($g.Label)' inbound rule(s)."
		}
		continue
	}
	# Third-party service: allow its own executable (not a port range), once.
	$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
	if (-not $svc -or -not $svc.PathName -or $svc.PathName -match '\\svchost\.exe') { continue }
	$exe = if ($svc.PathName -match '^"([^"]+)"') { $Matches[1] } else { ($svc.PathName -split '\s+')[0] }
	$ruleName = "Critical service: $name"
	if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $exe) -and
		$PSCmdlet.ShouldProcess($ruleName, "Allow inbound for $exe")) {
		New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Program $exe -Action Allow | Out-Null
		Write-Log -Level Info "Critical service ${name}: added inbound allow rule for $exe."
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
