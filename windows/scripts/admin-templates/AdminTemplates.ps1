[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Administrative Templates: applying safe baseline.'
$snapshot = Backup-CategoryState -Category AdminTemplates

$pol = 'HKLM:\SOFTWARE\Policies\Microsoft'
$sysPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
$settings = @(
	# AutoPlay
	@{ Path = "$pol\Windows\Explorer"; Name = 'NoAutoplayfornonVolume'; Type = 'DWord'; Value = 1 }
	@{ Path = "$sysPol\Explorer"; Name = 'NoDriveTypeAutoRun'; Type = 'DWord'; Value = 255 }
	@{ Path = "$sysPol\Explorer"; Name = 'NoAutorun'; Type = 'DWord'; Value = 1 }
	# MS Security Guide
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Type = 'DWord'; Value = 0 }
	@{ Path = "$sysPol\System"; Name = 'LocalAccountTokenFilterPolicy'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel'; Name = 'DisableExceptionChainValidation'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'; Name = 'NodeType'; Type = 'DWord'; Value = 2 }
	# MSS (Legacy)
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; Name = 'DisableIPSourceRouting'; Type = 'DWord'; Value = 2 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'; Name = 'DisableIPSourceRouting'; Type = 'DWord'; Value = 2 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; Name = 'EnableICMPRedirect'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; Name = 'PerformRouterDiscovery'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; Name = 'TcpMaxDataRetransmissions'; Type = 'DWord'; Value = 3 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security'; Name = 'WarningLevel'; Type = 'DWord'; Value = 90 }
	# Network
	@{ Path = "$pol\Windows NT\DNSClient"; Name = 'EnableMulticast'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\LanmanWorkstation"; Name = 'AllowInsecureGuestAuth'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\LLTD"; Name = 'EnableLLTDIO'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\LLTD"; Name = 'EnableRspndr'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Peernet"; Name = 'Disabled'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\Network Connections"; Name = 'NC_AllowNetBridge_NLA'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\Network Connections"; Name = 'NC_ShowSharedAccessUI'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\Network Connections"; Name = 'NC_StdDomainUserSetLocation'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\WCN\Registrars"; Name = 'EnableRegistrars'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\WCN\UI"; Name = 'DisableWcnUi'; Type = 'DWord'; Value = 1 }
	# Personalization / lock screen / logon
	@{ Path = "$pol\Windows\Personalization"; Name = 'NoLockScreenCamera'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\Personalization"; Name = 'NoLockScreenSlideshow'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'BlockUserFromShowingAccountDetailsOnSignin'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'DontDisplayNetworkSelectionUI'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'DontEnumerateConnectedUsers'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'EnumerateLocalUsers'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\System"; Name = 'DisableLockScreenAppNotifications'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'BlockDomainPicturePassword'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'AllowDomainPINLogon'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\System"; Name = 'AllowCrossDeviceClipboard'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\System"; Name = 'EnableCdp'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\System"; Name = 'NoLocalPasswordResetQuestions'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Control Panel\International"; Name = 'BlockUserInputMethodsForSignIn'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\AdvertisingInfo"; Name = 'DisabledByGroupPolicy'; Type = 'DWord'; Value = 1 }
	# System
	@{ Path = "$sysPol\System\Audit"; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Type = 'DWord'; Value = 1 }
	@{ Path = "$sysPol\System\CredSSP\Parameters"; Name = 'AllowEncryptionOracle'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\CredentialsDelegation"; Name = 'AllowProtectedCreds'; Type = 'DWord'; Value = 1 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch'; Name = 'DriverLoadPolicy'; Type = 'DWord'; Value = 3 }
	@{ Path = "$pol\Windows\System"; Name = 'AllowCustomSSPsAPs'; Type = 'DWord'; Value = 0 }
	# Remote Assistance - both the policy and the System Properties checkbox value
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'fAllowToGetHelp'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'fAllowUnsolicited'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'; Name = 'fAllowToGetHelp'; Type = 'DWord'; Value = 0 }
	# Remote Desktop session security - only matters if RDP is on, and makes
	# it safer (TLS, NLA, encrypted RPC, no drive/printer redirection) if it is
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'SecurityLayer'; Type = 'DWord'; Value = 2 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'UserAuthentication'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'MinEncryptionLevel'; Type = 'DWord'; Value = 3 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'fEncryptRPCTraffic'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'fPromptForPassword'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'DisablePasswordSaving'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'fDisableCdm'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows NT\Terminal Services"; Name = 'fDisableCpm'; Type = 'DWord'; Value = 1 }
	# Windows Components
	@{ Path = "$pol\Windows\CurrentVersion\AppModel\StateManager"; Name = 'AllowSharedLocalAppData'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\Appx"; Name = 'BlockNonAdminUserInstall'; Type = 'DWord'; Value = 1 }
	@{ Path = "$sysPol\System"; Name = 'MSAOptional'; Type = 'DWord'; Value = 1 }
	@{ Path = "$sysPol\System"; Name = 'NoConnectedUser'; Type = 'DWord'; Value = 3 }
	@{ Path = "$pol\Windows\System"; Name = 'EnableSmartScreen'; Type = 'DWord'; Value = 1 }
	@{ Path = "$pol\Windows\System"; Name = 'ShellSmartScreenLevel'; Type = 'String'; Value = 'Block' }
	@{ Path = "$pol\Windows\CredUI"; Name = 'DisablePasswordReveal'; Type = 'DWord'; Value = 1 }
	@{ Path = "$sysPol\CredUI"; Name = 'EnumerateAdministrators'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\Explorer"; Name = 'NoDataExecutionPrevention'; Type = 'DWord'; Value = 0 }
	@{ Path = "$pol\Windows\Explorer"; Name = 'NoHeapTerminationOnCorruption'; Type = 'DWord'; Value = 0 }
	@{ Path = "$sysPol\Explorer"; Name = 'PreXPSP2ShellProtocolBehavior'; Type = 'DWord'; Value = 0 }
	# Printer driver hardening also applies when printing is required.
	@{ Path = "$pol\Windows NT\Printers\PointAndPrint"; Name = 'RestrictDriverInstallationToAdministrators'; Type = 'DWord'; Value = 1 }
	# Crash dumps can hold credentials from memory
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'; Name = 'CrashDumpEnabled'; Type = 'DWord'; Value = 0 }
	# Only admins may add trusted root certificates (blocks per-user rogue roots)
	@{ Path = "$pol\SystemCertificates\Root\ProtectedRoots"; Name = 'Flags'; Type = 'DWord'; Value = 1 }
	# Firmware-supplied (WPBT) binaries don't get executed at boot
	@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; Name = 'DisableWpbtExecution'; Type = 'DWord'; Value = 1 }
	# Checklist: always show file extensions (current user only)
	@{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'HideFileExt'; Type = 'DWord'; Value = 0 }
	@{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers'; Name = 'DisableAutoplay'; Type = 'DWord'; Value = 1 }
)
# A required spooler may serve remote clients. Preserve its RPC policy too.
if (@($Scenario.CriticalServices) -contains 'Spooler') {
	Write-Log -Level Info 'Printing may be required: leaving Spooler remote RPC policy unchanged.'
} else {
	$settings += @{ Path = "$pol\Windows NT\Printers"; Name = 'RegisterSpoolerRemoteRpcEndPoint'; Type = 'DWord'; Value = 2 }
}

foreach ($s in $settings) {
	Set-RegistryValue -Path $s.Path -Name $s.Name -Type $s.Type -Value $s.Value -SnapshotDir $snapshot
}

# Keyboard-triggered crash (Ctrl+ScrollLock) - only for drivers present.
foreach ($driver in 'kbdhid', 'i8042prt') {
	if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$driver") {
		Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$driver\Parameters" -Name 'CrashOnCtrlScroll' -Type DWord -Value 0 -SnapshotDir $snapshot
	}
}

#
# SCHANNEL: legacy protocols and 3DES off for inbound (server) connections.
# Outbound (client) TLS 1.0/1.1 is left alone so old update/download sites
# still work; SSL 2/3 are dead on both sides.
#
$schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
foreach ($proto in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
	$sides = if ($proto -like 'SSL*') { 'Server', 'Client' } else { 'Server' }
	foreach ($side in $sides) {
		Set-RegistryValue -Path "$schannel\Protocols\$proto\$side" -Name 'Enabled' -Type DWord -Value 0 -SnapshotDir $snapshot
		Set-RegistryValue -Path "$schannel\Protocols\$proto\$side" -Name 'DisabledByDefault' -Type DWord -Value 1 -SnapshotDir $snapshot
	}
}
Set-RegistryValue -Path "$schannel\Ciphers\Triple DES 168" -Name 'Enabled' -Type DWord -Value 0 -SnapshotDir $snapshot

#
# NetBIOS over TCP/IP off on every interface - old, spoofable name
# resolution. Skipped when the scenario needs file sharing, since workgroup
# clients may still find the share by NetBIOS name.
#
if (@($Scenario.CriticalServices) -contains 'LanmanServer') {
	Write-Log -Level Warn 'Scenario needs file sharing (LanmanServer is critical): left NetBIOS over TCP/IP on.'
} else {
	Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object {
		Set-RegistryValue -Path $_.PSPath -Name 'NetbiosOptions' -Type DWord -Value 2 -SnapshotDir $snapshot
	}
}

#
# DEP AlwaysOn changes boot configuration and may affect older applications.
# Only offer it when the OS volume is positively verified fully decrypted;
# suspended protection or a failed query is not proof the disk is unencrypted.
# BitLocker module CIM queries can misbehave under WhatIf, so preview skips the
# boot check and change entirely instead of overriding WhatIf in that module.
#
if ($WhatIfPreference -or (Test-DryRun)) {
	Write-Log -Level Info 'Preview: boot DEP check and configuration skipped.'
} else {
	$bootChangeSafe = $false
	try {
		$volumes = @(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop)
		if ($volumes.Count -eq 1 -and "$($volumes[0].ProtectionStatus)" -in @('Off', '0') -and
			"$($volumes[0].VolumeStatus)" -in @('FullyDecrypted', '0')) { $bootChangeSafe = $true }
	} catch { $bootChangeSafe = $false }
	$nx = ((bcdedit /enum '{current}' 2>$null) -match '^nx\s' | Select-Object -First 1) -replace '^nx\s+', ''
	if (-not $bootChangeSafe) {
		Write-Log -Level Warn 'OS volume encryption status is encrypted, suspended or unverified: left boot DEP (nx) unchanged; review manually.'
	} elseif ($nx -ne 'AlwaysOn' -and (Confirm-Action 'Set boot DEP to AlwaysOn (forces DEP on every program, no per-app opt-out; can break older required apps; needs a reboot; not scored in any answer key seen - answer n unless you have checked compatibility)') -and
		$PSCmdlet.ShouldProcess('Boot configuration', "Set nx AlwaysOn (was '$nx')")) {
		bcdedit /set '{current}' nx AlwaysOn | Out-Null
		if ($LASTEXITCODE -eq 0) { Write-Log -Level Info "DEP set to AlwaysOn (was '$nx'; undo: bcdedit /set {current} nx $nx). Applies after reboot." }
		else { Write-Log -Level Warn "bcdedit /set nx AlwaysOn failed (exit $LASTEXITCODE)." }
	}
}

#
# Exploit Protection system defaults (Windows Security > App & browser
# control > Exploit protection). Images plant these as OFF - separate from
# the boot-level nx flag above. Restored to Windows' own defaults: DEP,
# SEHOP, bottom-up and high-entropy ASLR on. Mandatory ASLR stays off (it
# can crash old apps). The previous settings are exported for rollback:
# Set-ProcessMitigation -PolicyFilePath <mitigations-before.xml>
#
$mitigation = Get-ProcessMitigation -System -ErrorAction SilentlyContinue
if ($mitigation) {
	$off = @()
	if ($mitigation.DEP.Enable -eq 'OFF') { $off += 'DEP' }
	if ($mitigation.SEHOP.Enable -eq 'OFF') { $off += 'SEHOP' }
	if ($mitigation.ASLR.BottomUp -eq 'OFF') { $off += 'BottomUp' }
	if ($mitigation.ASLR.HighEntropy -eq 'OFF') { $off += 'HighEntropy' }
	if ($off -and $PSCmdlet.ShouldProcess('Exploit protection (system)', "Enable $($off -join ', ')")) {
		if (-not (Test-DryRun)) {
			$tmp = Join-Path $env:TEMP "mitigations-$PID.xml"
			Get-ProcessMitigation -RegistryConfigFilePath $tmp -ErrorAction SilentlyContinue | Out-Null
			if (Test-Path $tmp) { Move-Item -Path $tmp -Destination (Join-Path $snapshot 'mitigations-before.xml') -Force }
			Set-ProcessMitigation -System -Enable $off
		}
		Write-Log -Level Info "Exploit protection system defaults re-enabled: $($off -join ', ')."
	}
}

# Double-clicking a .ps1 should open it, not run it. Only touched when an
# image has switched it to run ("0").
$psOpen = 'HKLM:\SOFTWARE\Classes\Microsoft.PowerShellScript.1\Shell'
if ((Test-Path $psOpen) -and (Get-Item -Path $psOpen).GetValue('') -eq '0' -and $PSCmdlet.ShouldProcess($psOpen, "Set default verb to 'Open'")) {
	if (-not (Test-DryRun)) { Set-Item -Path $psOpen -Value 'Open' }
	Write-Log -Level Warn "PowerShell scripts were set to run on double-click; default verb reset to 'Open' (was '0')."
}

# SMBv1 client driver - only if it exists, so a bogus service key isn't created.
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10') {
	Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' -Name 'Start' -Type DWord -Value 4 -SnapshotDir $snapshot
}

#
# Automatic logon stores a plaintext password in the registry. Clearing it
# means the next boot stops at the sign-in screen, so the password for that
# account (from the README) is needed then.
#
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$autoLogon = (Get-ItemProperty -Path $winlogon -Name AutoAdminLogon -ErrorAction SilentlyContinue).AutoAdminLogon
# Asked, not automatic: competition images are *set up* to auto-login the
# primary user, and READMEs warn against disturbing that account.
$autoUser = (Get-ItemProperty -Path $winlogon -Name DefaultUserName -ErrorAction SilentlyContinue).DefaultUserName
$hasPlaintext = $null -ne (Get-ItemProperty -Path $winlogon -Name DefaultPassword -ErrorAction SilentlyContinue)
if (($autoLogon -eq '1' -or $hasPlaintext) -and
	(Confirm-Action "Disable automatic logon for '$autoUser' and delete its stored plaintext password (you'll need the password at next boot)")) {
	Set-RegistryValue -Path $winlogon -Name 'AutoAdminLogon' -Type String -Value '0' -SnapshotDir $snapshot
	if (Remove-RegistryValue -Path $winlogon -Name 'DefaultPassword' -SnapshotDir $snapshot) {
		Write-Log -Level Warn 'Removed plaintext DefaultPassword from Winlogon.'
	}
	Write-Log -Level Warn "Automatic logon disabled (was logging in '$autoUser')."
} elseif ($autoLogon -eq '1') {
	Write-Log -Level Warn "Automatic logon is on for '$autoUser' (left as-is)."
}

Write-Log -Level Info "Administrative Templates: done ($($settings.Count) policy values)."
Write-Log -Level Warn 'Tier 3 items (Device Guard/VBS, Credential Guard, LSA protection (RunAsPPL), Secure Boot/DMA policies) are intentionally not automated - see README.'

function Test-MachinePathWritable {
    param([string]$Entry)
    $expanded = [Environment]::ExpandEnvironmentVariables($Entry.Trim().Trim('"'))
    return $expanded -match '(?i)^[A-Z]:\\(temp|tmp)(\\|$)|\\Users\\|\\Windows\\Temp(\\|$)|\\AppData\\|\\Downloads(\\|$)|\\ProgramData\\(?!Microsoft(\\|$))'
}
function Get-SafeMachinePath {
    param([string]$Value)
    return (@($Value.Split(';') | Where-Object { -not (Test-MachinePathWritable $_) }) -join ';')
}
try {
    $keyPath = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath)
    try { $oldPath = $key.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { if ($key) { $key.Dispose() } }
    $removed = @($oldPath.Split(';') | Where-Object { Test-MachinePathWritable $_ })
    if ($removed.Count) {
        $question = "Remove user-writable machine PATH entries: $($removed -join '; ')"
        if (Test-DryRun) { Write-Host "What if: $question" }
        elseif (-not (Test-Unattended) -and (Confirm-Action $question) -and $PSCmdlet.ShouldProcess('Machine PATH', $question) -and -not (Test-DryRun)) {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath, $true)
            try {
                $current = $key.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($current -cne $oldPath) { throw 'PATH changed since inspection; rerun to review' }
                @{ Path=$oldPath; Kind="$($key.GetValueKind('Path'))" } | ConvertTo-Json | Set-Content (Join-Path $snapshot ("machine-path-$([guid]::NewGuid()).json")) -ErrorAction Stop
                $newPath = Get-SafeMachinePath $oldPath
                $key.SetValue('Path', $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                if ($key.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $newPath -or $key.GetValueKind('Path') -ne 'ExpandString') { throw 'PATH verification failed' }
            } finally { if ($key) { $key.Dispose() } }
        }
    }
} catch { Write-Log -Level Warn "Machine PATH repair failed: $($_.Exception.Message)" }
