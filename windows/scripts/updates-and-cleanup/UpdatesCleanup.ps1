[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Updates: configuring automatic downloads with installation notification.'

# Some scenarios forbid updating (e.g. "Please do not update the server") -
# doing it anyway costs points, so every update action is skipped then.
$readmeText = Get-ScenarioReadmeText -NoOpen
if ((Test-ReadmeForbidsUpdates $readmeText) -or $Scenario.NoUpdates) {
	Write-Log -Level Warn 'The README says not to update this machine - skipped all update settings, app updates and update checks.'
	Write-Log -Level Info 'Updates: done.'
	return
}

if ($PSCmdlet.ShouldProcess('Windows Update', 'Enable automatic download and notify before installation')) {
	Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate' -Type DWord -Value 0
	Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'AUOptions' -Type DWord -Value 3
}

# Windows Recovery Environment disabled is a planted vuln (and blocks repair).
# reagentc prints status (even success) on stderr, which PowerShell 5.1
# turns into a terminating error under main.ps1's 'Stop' preference.
$reInfo = & { $ErrorActionPreference = 'Continue'; reagentc /info 2>&1 | Out-String }
if ($reInfo -match 'Windows RE status:\s*Disabled' -and -not (Test-DryRun) -and $PSCmdlet.ShouldProcess('Windows Recovery Environment', 'Enable')) {
	& { $ErrorActionPreference = 'Continue'; reagentc /enable 2>&1 | Out-Null }
	if ($LASTEXITCODE -eq 0) { Write-Log -Level Info 'Windows Recovery Environment enabled.' }
	else { Write-Log -Level Warn "reagentc /enable exited $LASTEXITCODE - WinRE image may be missing." }
}

#
# Tier 2: update third-party apps (scored as "Chrome/Notepad++/... has been
# updated"). winget upgrades in place, so programs stay at their default
# location. Needs internet; shows what it would update before asking.
#
$winget = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
if (-not $winget) {
	$winget = Get-ChildItem -Path "$env:ProgramFiles\WindowsApps" -Filter winget.exe -Recurse -Depth 2 -ErrorAction SilentlyContinue |
		Where-Object { $_.FullName -match 'DesktopAppInstaller_[^\\]*_x64__' } | Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
}
if ($winget -and (Test-DryRun)) {
	Write-Log -Level Info 'Preview: skipped winget source access and app updates.'
} elseif ($winget) {
	$pending = @(& $winget upgrade --accept-source-agreements --disable-interactivity 2>$null |
			Where-Object { $_ -match '\S+\s+\S+\s+\d[\w\.\-]*\s+\d[\w\.\-]*\s+\w+\s*$' -and $_ -notmatch '^(Name|-)' } | ForEach-Object { $_.Trim() })
	if ($pending.Count -eq 0) {
		Write-Log -Level Info 'winget: no app updates found (or no internet).'
	} elseif ((Confirm-Action "Update $($pending.Count) app(s) with winget: $((($pending | ForEach-Object { ($_ -split '\s{2,}')[0] }) -join ', '))") -and
		-not (Test-DryRun) -and $PSCmdlet.ShouldProcess('Installed applications', 'winget upgrade --all')) {
		$proc = Start-Process -FilePath $winget -ArgumentList 'upgrade', '--all', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity' -PassThru -WindowStyle Hidden
		if ($proc.WaitForExit(1800000)) { Write-Log -Level Info "winget upgrade finished (exit $($proc.ExitCode)) - check the apps' About pages." }
		else { Write-Log -Level Warn 'winget upgrade still running after 30 min - left running.' }
	}
} else {
	Write-Log -Level Warn 'winget not found - update Chrome/Notepad++/etc. by hand (Help > About / Check for updates).'
}

if ((Confirm-Action 'Check for and download available Windows updates now (no auto-install/reboot)') -and -not (Test-DryRun) -and $PSCmdlet.ShouldProcess('Windows Update', 'Check and download updates')) {
	try {
		if (-not (Get-Module -ListAvailable -Name PSWindowsUpdate)) {
			Write-Log -Level Warn 'PSWindowsUpdate module not installed; skipping update check. Install it manually if needed.'
		} else {
			Import-Module PSWindowsUpdate
			Get-WindowsUpdate -Download -AcceptAll -IgnoreReboot
		}
	} catch {
		Write-Log -Level Warn "Windows Update check failed: $($_.Exception.Message)"
	}
}

Write-Log -Level Info 'Updates: done - review effective policies and installer restart requirements before installing updates.'
