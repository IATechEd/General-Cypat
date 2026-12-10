[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Services: capturing rollback snapshot.'
$snapshot = Backup-CategoryState -Category Services

$noUpdates = [bool]$Scenario.NoUpdates
$critical = @($Scenario.CriticalServices)
# Dependencies/companions of roles marked required are never disabled either, but
# only CriticalServices get forced startup types and firewall treatment.
$protected = @(@($Scenario.CriticalServices) + @($Scenario.ProtectedServices) | Where-Object { $_ } | Select-Object -Unique)
# Anything a required service depends on is protected too, even when no role was picked.
try {
	$protected = @($protected + @(Get-ServiceDependencyClosure -Roots @($protected)) | Where-Object { $_ } | Select-Object -Unique)
} catch { Write-Verbose "Dependency closure unavailable: $($_.Exception.Message)" }
if ($critical.Count -gt 0) {
	Write-Log -Level Info "Protected by cnf\scenario.psd1, will not be touched: $($critical -join ', ')"
}

function Disable-ServiceSafely {
	[CmdletBinding(SupportsShouldProcess)]
	param([Parameter(Mandatory)][string]$Name, [string]$Label = $Name)
	if ($protected -contains $Name) {
		Write-Log -Level Warn "Skipped disabling '$Name' ($Label): protected as a required service or dependency."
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
# listed and asked about together (the README is not read; you decide).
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
$offer = @(foreach ($name in $roleServices.Keys) {
		$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
		if (-not $svc -or ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') -or $protected -contains $name) { continue }
		$name
	})
if ($offer -and (Confirm-Action "Disable role service(s) (skip any the README requires): $(($offer | ForEach-Object { "$_ ($($roleServices[$_]))" }) -join ', ')")) {
	foreach ($name in $offer) { Disable-ServiceSafely -Name $name -Label $roleServices[$name] }
}

#
# Tier 2b: consumer, discovery and legacy-networking services the CIS benchmarks
# disable. Rarely needed on a competition image, but one prompt covers them all so
# you can say no if the README needs any (required roles are never offered).
#
$cisServices = [ordered]@{
	bthserv        = 'Bluetooth support'
	MapsBroker     = 'Downloaded Maps Manager'
	GameInputSvc   = 'GameInput service'
	lfsvc          = 'Geolocation service'
	XblAuthManager = 'Xbox Live Auth Manager'
	XblGameSave    = 'Xbox Live Game Save'
	XboxNetApiSvc  = 'Xbox Live Networking'
	XboxGipSvc     = 'Xbox Accessory Management'
	WerSvc         = 'Windows Error Reporting'
	icssvc         = 'Windows Mobile Hotspot'
	p2psvc         = 'Peer Networking Grouping'
	p2pimsvc       = 'Peer Networking Identity Manager'
	PNRPAutoReg    = 'PNRP Machine Name Publication'
	PNRPsvc        = 'Peer Name Resolution Protocol'
	RpcLocator     = 'Remote Procedure Call (RPC) Locator'
	irmon          = 'Infrared monitor'
	lltdsvc        = 'Link-Layer Topology Discovery Mapper'
}
$offerCis = @(foreach ($name in $cisServices.Keys) {
		if ($roleServices.Contains($name)) { continue }
		$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
		if (-not $svc -or ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') -or $protected -contains $name) { continue }
		$name
	})
if ($offerCis -and (Test-DryRun)) { Write-Log -Level Info "Preview: would offer to disable $($offerCis -join ', ')." }
elseif ($offerCis -and (Confirm-Action "Disable $($offerCis.Count) CIS-listed service(s) (answer n if the README needs any): $(($offerCis | ForEach-Object { "$_ ($($cisServices[$_]))" }) -join ', ')")) {
	foreach ($name in $offerCis) { Disable-ServiceSafely -Name $name -Label $cisServices[$name] }
}

# Management and recovery services get their own prompt each: turning one off removes a
# capability you may be relying on, and the bundle above would hide that.
$individual = [ordered]@{
	WMSvc  = @{ Label = 'Web Management Service'; Loses = 'remote IIS management (the site itself keeps serving)'; Needs = 'W3SVC' }
	Wecsvc = @{ Label = 'Windows Event Collector'; Loses = 'receiving forwarded events from other machines'; Needs = 'WinRM' }
	sshd   = @{ Label = 'OpenSSH Server'; Loses = 'all SSH logins to this machine'; Needs = '' }
	sacsvr = @{ Label = 'Special Administration Console Helper'; Loses = 'the emergency command prompt over EMS'; Needs = '' }
}
foreach ($name in $individual.Keys) {
	$info = $individual[$name]
	$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
	if (-not $svc -or ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') -or $protected -contains $name) { continue }
	if ($info.Needs -and $protected -contains $info.Needs) { Write-Log -Level Info "Not offering to disable '$name': '$($info.Needs)' is marked required."; continue }
	if (Test-DryRun) { Write-Log -Level Info "Preview: would offer to disable '$name' ($($info.Label))."; continue }
	if (Confirm-Action "Disable '$name' ($($info.Label)) - you lose $($info.Loses); answer n if the README needs it") { Disable-ServiceSafely -Name $name -Label $info.Label }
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
# A required RDP role needs its listener service kept enabled too.
if ($Scenario.RdpRequired -and -not $mustRun.Contains('TermService')) { $mustRun['TermService'] = 'Manual' }

# Scoring checks Windows Update as "set to automatic", not just "not disabled"
# - unless the scenario file says not to update.
$raiseToAutomatic = @(if (-not $noUpdates) { 'wuauserv' })

foreach ($name in $mustRun.Keys) {
	if ($name -in 'mpssvc', 'BFE') {
		Write-Log -Level Info "Left '$name' to the Firewall category so required-access checks precede activation."
		continue
	}
	if ($name -eq 'wuauserv' -and $noUpdates) {
		Write-Log -Level Info 'Left wuauserv unchanged: updates are forbidden by the scenario file.'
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
	if ($protected -contains $name) {
		Write-Log -Level Warn "Skipped disabling '$name' ($($sessionRisk[$name])): protected as a required service or dependency."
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
} else {
	# The README is not read for this: always ask, since RDP may be required.
	if (Confirm-Action "Deny Remote Desktop connections$(if ($isRdpSession) { ' (you are on RDP right now)' }) - check the README does not require it") {
		Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Type DWord -Value 1 -SnapshotDir $snapshot
		if (Test-DryRun) { Write-Log -Level Info 'Would deny RDP via registry.' }
		else { Write-Log -Level Info 'RDP denied via registry.' }
	} else {
		Write-Log -Level Warn 'Skipped denying RDP: declined.'
	}
}

# Low-privileged principals holding change-config/write-permission rights on a service can take it
# over; one grouped, ask-first fix. A failure here must not fail the rest of the category.
try { Repair-ServiceObjectDangerousRights -WhatIf:$WhatIfPreference }
catch { Write-Log -Level Warn "Service permission hardening could not complete: $($_.Exception.Message)" }

Write-Log -Level Info 'Services: done.'
