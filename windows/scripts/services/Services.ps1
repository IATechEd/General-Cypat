[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Services: capturing rollback snapshot.'
$snapshot = Backup-CategoryState -Category Services

$readmeText = Get-ScenarioReadmeText -NoOpen
$noUpdates = $Scenario.NoUpdates -or (Test-ReadmeForbidsUpdates $readmeText)
$critical = @($Scenario.CriticalServices)
if ($critical.Count -gt 0) {
	Write-Log -Level Info "Protected by cnf\scenario.psd1, will not be touched: $($critical -join ', ')"
}

function Disable-ServiceSafely {
	[CmdletBinding(SupportsShouldProcess)]
	param([Parameter(Mandatory)][string]$Name, [string]$Label = $Name)
	if ($critical -contains $Name) {
		Write-Log -Level Warn "Skipped disabling '$Name' ($Label): listed in cnf\scenario.psd1 CriticalServices."
		return
	}
	$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
	if ($null -eq $svc) { return }
	if ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') { return }
	if ($PSCmdlet.ShouldProcess($Name, 'Stop and disable') -and -not (Test-DryRun)) {
		if ($svc.Status -ne 'Stopped' -and -not (Stop-ServiceBounded -Name $Name)) {
			Write-Log -Level Warn "Skipped disabling '$Name': it did not stop normally; review its status."
			return
		}
		try {
			Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
			Write-Log -Level Info "Disabled service: $Name"
		} catch { Write-Log -Level Warn "Could not disable '$Name': $($_.Exception.Message)" }
	}
}

#
# Tier 1: safe to disable unconditionally (subject to the CriticalServices guard above).
#
$safeDisable = @(
	'wercplsupport'
)
foreach ($name in $safeDisable) { Disable-ServiceSafely -Name $name }

#
# Tier 2: services a scenario may *need* (web/FTP server, SNMP, printing,
# remote administration). Disabling a required one is a penalty, so they're
# listed and asked about together - and left out entirely when the README
# mentions them.
#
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
	MSiSCSI        = 'Microsoft iSCSI Initiator (network storage)'
	SharedAccess   = 'Internet Connection Sharing / mobile hotspot'
	SSDPSRV        = 'SSDP network discovery'
	upnphost       = 'UPnP device host'
	BTAGService    = 'Bluetooth audio gateway'
	RasAuto        = 'Remote access auto connection manager'
	WMPNetworkSvc  = 'Windows Media network sharing'
}
$readmeWords = @{ IISADMIN = 'IIS|web ?server|website|http'; W3SVC = 'IIS|web ?server|website|http'; FTPSVC = 'FTP'; SNMP = 'SNMP'
	simptcp = 'simple TCP'; TlntSvr = 'telnet'; RemoteRegistry = 'remote registry'; RemoteAccess = 'routing|VPN|remote access'; Spooler = 'print'; MSiSCSI = 'iSCSI|network.?storage|storage area network|\bSAN\b'
	SharedAccess = 'internet connection sharing|\bICS\b|hotspot|internet sharing'; SSDPSRV = 'SSDP|UPnP|network discovery'; upnphost = 'UPnP|SSDP|network discovery'
	BTAGService = 'bluetooth'; RasAuto = 'VPN|remote access|dial.?up'; WMPNetworkSvc = 'windows media|media sharing|media streaming' }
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
$raiseToAutomatic = @(if (-not $noUpdates) { 'wuauserv' })

foreach ($name in $mustRun.Keys) {
	if ($name -in 'mpssvc', 'BFE') {
		Write-Log -Level Info "Left '$name' to the Firewall category so required-access checks precede activation."
		continue
	}
	if ($name -eq 'wuauserv' -and $noUpdates) {
		Write-Log -Level Info 'Left wuauserv unchanged: updates are forbidden by the scenario or README.'
		continue
	}
	$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
	if ($null -eq $svc) { continue }
	$startType = $mustRun[$name]
	if ($svc.StartType -eq 'Automatic' -and $svc.Status -eq 'Stopped' -and $PSCmdlet.ShouldProcess($name, 'Start') -and -not (Test-DryRun)) {
		Start-Service -Name $name -ErrorAction SilentlyContinue
		Start-Sleep -Seconds 2
		if ((Get-Service -Name $name).Status -eq 'Running') { Write-Log -Level Info "Started stopped automatic service: $name" }
		else { Write-Log -Level Warn "Automatic service $name will not stay running - something is breaking it (check its event log entries, binary and permissions)." }
		continue
	}
	$needsChange = $svc.StartType -eq 'Disabled' -or ($name -in $raiseToAutomatic -and $svc.StartType -ne 'Automatic')
	if (-not $needsChange) { continue }
	if ($PSCmdlet.ShouldProcess($name, "Set start type to $startType") -and -not (Test-DryRun)) {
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
	if ($name -eq 'SessionEnv' -and $Scenario.RdpRequired) {
		Write-Log -Level Info "Skipped disabling '$name': the scenario requires RDP."
		continue
	}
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
		Disable-ServiceSafely -Name $name -Label $sessionRisk[$name]
	}
}

#
# Tier 1: unquoted service paths. "C:\Program Files\App\svc.exe" without
# quotes lets a planted C:\Program.exe run as the service account. Only
# paths whose executable really exists are rewritten, and the fix is exactly
# the same path in quotes, so nothing about the service changes.
#
Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
	if ($_.PSChildName -eq 'wuauserv' -and $noUpdates) { return }
	$imagePath = $_.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
	if (-not $imagePath -or $imagePath.StartsWith('"')) { return }
	if ($imagePath -notmatch '^(?<exe>[^"]+?\.exe)(?<args>\s.*)?$') { return }
	$exe = $Matches.exe
	$arguments = $Matches.args
	if ($exe -notmatch ' ' -or -not (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($exe)))) { return }
	$fixed = '"{0}"{1}' -f $exe, $arguments
	Set-RegistryValue -Path $_.PSPath -Name 'ImagePath' -Type ExpandString -Value $fixed -SnapshotDir $snapshot
	if (Test-DryRun) { Write-Log -Level Info "Would quote service path for '$($_.PSChildName)': $fixed" }
	else { Write-Log -Level Info "Quoted unquoted service path for '$($_.PSChildName)': $fixed" }
}


#
# RDP - this is the registry setting Aeacus actually scores ("Remote desktop
# sharing is turned off"), distinct from the SessionEnv service above. Driven
# by cnf\scenario.psd1's RdpRequired, not guessed.
#
if ($Scenario.RdpRequired) {
	Write-Log -Level Info 'Scenario requires RDP: allowing it and adding configured users; existing group members remain unchanged.'
	Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 0 -SnapshotDir $snapshot
	$rdpUsers = @($Scenario.RdpAllowedUsers | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	if ($rdpUsers.Count -and -not (Test-DryRun)) {
		try {
			$rdpGroup = Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction Stop
			if (-not $rdpGroup) { throw 'Built-in Remote Desktop Users group unavailable.' }
			$rdpMembers = @(Get-LocalGroupMember -Group $rdpGroup.Name -ErrorAction Stop)
			if (@($rdpMembers | Where-Object { -not $_.SID.Value }).Count) { throw 'A Remote Desktop Users member has no readable SID.' }
			$rdpMemberSids = @($rdpMembers | ForEach-Object { "$($_.SID.Value)" })
			foreach ($user in $rdpUsers) {
				try {
					if ($user -match '^S-1-\d+(?:-\d+)+$') { $sid = [Security.Principal.SecurityIdentifier]::new($user) }
					elseif ($user -notmatch '[@\\]' -or $user -match '^\.\\') {
						$localName = $user -replace '^\.\\', ''
						$local = Get-LocalUser -Name $localName -ErrorAction Stop
						if (-not $local.SID.Value) { throw 'Local account SID unavailable.' }
						$sid = $local.SID
					} else { $sid = ([Security.Principal.NTAccount]$user).Translate([Security.Principal.SecurityIdentifier]) }
					$accounts = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "SID='$($sid.Value)'" -ErrorAction Stop)
					if ($accounts.Count -ne 1 -or "$($accounts[0].SID)" -ne "$($sid.Value)") { throw 'Identity is not a uniquely verified user.' }
					if ($sid.Value -in $rdpMemberSids) { continue }
					if ($PSCmdlet.ShouldProcess($user, 'Add to Remote Desktop Users')) {
						Add-LocalGroupMember -Group $rdpGroup.Name -Member $sid.Value -ErrorAction Stop
						$rdpMemberSids += "$($sid.Value)"
						Write-Log -Level Info "Added '$user' to Remote Desktop Users."
					}
				} catch { Write-Log -Level Warn "Could not add '$user' to Remote Desktop Users: $($_.Exception.Message)" }
			}
		} catch { Write-Log -Level Warn "Could not verify Remote Desktop Users membership: $($_.Exception.Message)" }
	}
} elseif ($isRdpSession -or ($readmeText -and $readmeText -match '(?i)remote desktop|\bRDP\b')) {
	# On RDP right now, or the README talks about Remote Desktop (it may be
	# required) - ask instead of switching it off.
	if (Confirm-Action 'Deny Remote Desktop connections (you are on RDP, or the README mentions Remote Desktop - check it is not required)') {
		Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 1 -SnapshotDir $snapshot
		if (Test-DryRun) { Write-Log -Level Info 'Would deny RDP via registry.' }
		else { Write-Log -Level Info 'RDP denied via registry.' }
	} else {
		Write-Log -Level Warn 'Skipped denying RDP: current session is RDP and user declined.'
	}
} else {
	Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 1 -SnapshotDir $snapshot
	if (Test-DryRun) { Write-Log -Level Info 'Would deny RDP via registry.' }
	else { Write-Log -Level Info 'RDP denied via registry.' }
}

# Low-privileged principals holding change-config/write-permission rights on a service can take it
# over; one grouped, ask-first fix. A failure here must not fail the rest of the category.
try { Repair-ServiceObjectDangerousRights -WhatIf:$WhatIfPreference }
catch { Write-Log -Level Warn "Service permission hardening could not complete: $($_.Exception.Message)" }

Write-Log -Level Info 'Services: done.'
