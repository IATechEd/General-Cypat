[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Services: capturing rollback snapshot.'
$snapshot = Backup-CategoryState -Category Services

$critical = @($Scenario.CriticalServices)
if ($critical.Count -gt 0) {
	Write-Log -Level Info "Protected by cnf\scenario.psd1, will not be touched: $($critical -join ', ')"
}

function Disable-ServiceSafely {
	param([Parameter(Mandatory)][string]$Name, [string]$Label = $Name)
	if ($critical -contains $Name) {
		Write-Log -Level Warn "Skipped disabling '$Name' ($Label): listed in cnf\scenario.psd1 CriticalServices."
		return
	}
	$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
	if ($null -eq $svc) { return }
	if ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') { return }
	if ($PSCmdlet.ShouldProcess($Name, 'Stop and disable')) {
		if ($svc.Status -ne 'Stopped') { $null = Stop-ServiceBounded -Name $Name }
		Set-Service -Name $Name -StartupType Disabled -ErrorAction SilentlyContinue
		Write-Log -Level Info "Disabled service: $Name"
	}
}

#
# Tier 1: safe to disable unconditionally (subject to the CriticalServices guard above).
#
$safeDisable = @(
	'BTAGService', 'SharedAccess', 'MSiSCSI', 'wercplsupport', 'RasAuto',
	'WMPNetworkSvc', 'SSDPSRV', 'upnphost'
)
foreach ($name in $safeDisable) { Disable-ServiceSafely -Name $name }

#
# Tier 2: services a scenario may *need* (web/FTP server, SNMP, printing,
# remote administration). Disabling a required one is a penalty, so they're
# listed and asked about together - and left out entirely when the README
# mentions them.
#
$readmeText = Get-ScenarioReadmeText -NoOpen
$roleServices = [ordered]@{
	IISADMIN       = 'IIS Admin (web server)'
	W3SVC          = 'World Wide Web Publishing (IIS web server)'
	FTPSVC         = 'Microsoft FTP Service'
	SNMP           = 'SNMP Service'
	simptcp        = 'Simple TCP/IP Services'
	TlntSvr        = 'Telnet Server'
	RemoteRegistry = 'Remote Registry'
	RemoteAccess   = 'Routing and Remote Access'
	Spooler        = 'Print Spooler (printing)'
}
$readmeWords = @{ IISADMIN = 'IIS|web ?server|website|http'; W3SVC = 'IIS|web ?server|website|http'; FTPSVC = 'FTP'; SNMP = 'SNMP'
	simptcp = 'simple TCP'; TlntSvr = 'telnet'; RemoteRegistry = 'remote registry'; RemoteAccess = 'routing|VPN|remote access'; Spooler = 'print' }
$offer = @(foreach ($name in $roleServices.Keys) {
		$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
		if (-not $svc -or ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') -or $critical -contains $name) { continue }
		if ($readmeText -and $readmeText -match "(?i)$($readmeWords[$name])") { Write-Log -Level Info "Left '$name' ($($roleServices[$name])) alone: the README mentions it."; continue }
		$name
	})
if ($offer -and (Confirm-Action "Disable service(s) not mentioned in the README: $(($offer | ForEach-Object { "$_ ($($roleServices[$_]))" }) -join ', ')")) {
	foreach ($name in $offer) { Disable-ServiceSafely -Name $name -Label $roleServices[$name] }
}

#
# Tier 1: images plant vulns by *disabling* core services too (seen on a
# practice image: EventLog and Dhcp disabled). Only services currently set to
# Disabled are touched - they go back to their Windows default start type.
# Scenario-critical services are included: a disabled critical service is
# almost certainly a planted vuln.
#
$mustRun = [ordered]@{
	EventLog              = 'Automatic'
	mpssvc                = 'Automatic'
	BFE                   = 'Automatic'
	WinDefend             = 'Automatic'
	wscsvc                = 'Automatic'
	Dhcp                  = 'Automatic'
	Dnscache              = 'Automatic'
	LanmanServer          = 'Automatic'
	W32Time               = 'Automatic'
	wuauserv              = 'Automatic'
	SecurityHealthService = 'Manual'
	WdNisSvc              = 'Manual'
}
foreach ($name in $critical) { if (-not $mustRun.Contains($name)) { $mustRun[$name] = 'Automatic' } }

# Scoring checks Windows Update as "set to automatic", not just "not disabled"
# - unless the README says not to update.
$raiseToAutomatic = @(if (-not ((Test-ReadmeForbidsUpdates $readmeText) -or $Scenario.NoUpdates)) { 'wuauserv' })

foreach ($name in $mustRun.Keys) {
	$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
	if ($null -eq $svc) { continue }
	$startType = $mustRun[$name]
	if ($svc.StartType -eq 'Automatic' -and $svc.Status -eq 'Stopped' -and $PSCmdlet.ShouldProcess($name, 'Start')) {
		Start-Service -Name $name -ErrorAction SilentlyContinue
		Start-Sleep -Seconds 2
		if ((Get-Service -Name $name).Status -eq 'Running') { Write-Log -Level Info "Started stopped automatic service: $name" }
		else { Write-Log -Level Warn "Automatic service $name will not stay running - something is breaking it (check its event log entries, binary and permissions)." }
		continue
	}
	$needsChange = $svc.StartType -eq 'Disabled' -or ($name -in $raiseToAutomatic -and $svc.StartType -ne 'Automatic')
	if (-not $needsChange) { continue }
	if ($PSCmdlet.ShouldProcess($name, "Set start type to $startType")) {
		try {
			Set-Service -Name $name -StartupType $startType -ErrorAction Stop
			if ($startType -eq 'Automatic') { Start-Service -Name $name -ErrorAction SilentlyContinue }
			Write-Log -Level Info "Service $name set to $startType (was $($svc.StartType))"
		} catch {
			# Defender-family services are tamper-protected from Set-Service.
			Write-Log -Level Warn "Could not re-enable '$name' (was Disabled): $($_.Exception.Message) - fix via services.msc or the owning policy."
		}
	}
}

#
# Tier 2: could sever the operator's own session - precondition-checked, then confirm-gated.
#
$sessionRisk = @{
	'SessionEnv' = 'Remote Desktop Configuration'
	'sshd'       = 'OpenSSH SSH Server'
	'WinRM'      = 'Windows Remote Management (PowerShell remoting)'
}

$isRdpSession = -not [string]::IsNullOrEmpty($env:SESSIONNAME) -and $env:SESSIONNAME -ne 'Console'
$sshListening = $null -ne (Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue)
$isRemotingSession = $null -ne $PSSenderInfo

foreach ($name in $sessionRisk.Keys) {
	if ($critical -contains $name) {
		Write-Log -Level Warn "Skipped disabling '$name' ($($sessionRisk[$name])): listed in cnf\scenario.psd1 CriticalServices."
		continue
	}
	$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
	if ($null -eq $svc) { continue }

	$risky = ($name -eq 'SessionEnv' -and $isRdpSession) -or ($name -eq 'sshd' -and $sshListening -and -not $isRdpSession) -or
		($name -eq 'WinRM' -and $isRemotingSession)
	if ($risky) {
		Write-Log -Level Warn "Skipped disabling '$name' ($($sessionRisk[$name])): the current session may depend on it."
		continue
	}

	if (Confirm-Action "Disable service '$name' ($($sessionRisk[$name]))") {
		if ($PSCmdlet.ShouldProcess($name, 'Stop and disable')) {
			if ($svc.Status -ne 'Stopped') { $null = Stop-ServiceBounded -Name $name }
			Set-Service -Name $name -StartupType Disabled -ErrorAction SilentlyContinue
			Write-Log -Level Info "Disabled service: $name"
		}
	}
}

#
# Tier 1: unquoted service paths. "C:\Program Files\App\svc.exe" without
# quotes lets a planted C:\Program.exe run as the service account. Only
# paths whose executable really exists are rewritten, and the fix is exactly
# the same path in quotes, so nothing about the service changes.
#
Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
	$imagePath = $_.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
	if (-not $imagePath -or $imagePath.StartsWith('"')) { return }
	if ($imagePath -notmatch '^(?<exe>[^"]+?\.exe)(?<args>\s.*)?$') { return }
	$exe = $Matches.exe
	$arguments = $Matches.args
	if ($exe -notmatch ' ' -or -not (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($exe)))) { return }
	$fixed = '"{0}"{1}' -f $exe, $arguments
	Set-RegistryValue -Path $_.PSPath -Name 'ImagePath' -Type ExpandString -Value $fixed -SnapshotDir $snapshot
	Write-Log -Level Info "Quoted unquoted service path for '$($_.PSChildName)': $fixed"
}


#
# RDP - this is the registry setting Aeacus actually scores ("Remote desktop
# sharing is turned off"), distinct from the SessionEnv service above. Driven
# by cnf\scenario.psd1's RdpRequired, not guessed.
#
if ($Scenario.RdpRequired) {
	Write-Log -Level Info 'Scenario requires RDP: allowing it and restricting to RdpAllowedUsers.'
	Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 0 -SnapshotDir $snapshot
	foreach ($user in @($Scenario.RdpAllowedUsers)) {
		try { Add-LocalGroupMember -Group 'Remote Desktop Users' -Member $user -ErrorAction Stop }
		catch { Write-Log -Level Warn "Could not add '$user' to Remote Desktop Users: $($_.Exception.Message)" }
	}
} elseif ($isRdpSession -or ($readmeText -and $readmeText -match '(?i)remote desktop|\bRDP\b')) {
	# On RDP right now, or the README talks about Remote Desktop (it may be
	# required) - ask instead of switching it off.
	if (Confirm-Action 'Deny Remote Desktop connections (you are on RDP, or the README mentions Remote Desktop - check it is not required)') {
		Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 1 -SnapshotDir $snapshot
		Write-Log -Level Info 'RDP denied via registry.'
	} else {
		Write-Log -Level Warn 'Skipped denying RDP: current session is RDP and user declined.'
	}
} else {
	Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 1 -SnapshotDir $snapshot
	Write-Log -Level Info 'RDP denied via registry.'
}

Write-Log -Level Info 'Services: done.'
