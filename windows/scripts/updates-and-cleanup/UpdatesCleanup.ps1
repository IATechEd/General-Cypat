[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Updates: configuring automatic downloads with installation notification.'

# Some scenarios forbid updating (e.g. "Please do not update the server") -
# doing it anyway costs points, so every update action is skipped then.
if ($Scenario.NoUpdates) {
	Write-Log -Level Warn 'The scenario file says not to update this machine - skipped all update settings, app updates and update checks.'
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
# Third-party apps (Chrome, 7-Zip, Notepad++, LibreOffice...) are never updated
# by the script: update them by hand (Help > About / Check for updates) -
# see the checklist.
#
Write-Log -Level Info 'Third-party app updates are manual (not done by the script).'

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
