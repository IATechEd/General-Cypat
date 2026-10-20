[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Updates: enabling automatic updates (not forcing install or restart).'

if ($PSCmdlet.ShouldProcess('Windows Update', 'Enable automatic updates')) {
	Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate' -Type DWord -Value 0
	Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'AUOptions' -Type DWord -Value 4
}

# Windows Recovery Environment disabled is a planted vuln (and blocks repair).
$reInfo = reagentc /info 2>$null | Out-String
if ($reInfo -match 'Windows RE status:\s*Disabled' -and $PSCmdlet.ShouldProcess('Windows Recovery Environment', 'Enable')) {
	reagentc /enable | Out-Null
	if ($LASTEXITCODE -eq 0) { Write-Log -Level Info 'Windows Recovery Environment enabled.' }
	else { Write-Log -Level Warn "reagentc /enable exited $LASTEXITCODE - WinRE image may be missing." }
}

if (Confirm-Action 'Check for and download available Windows updates now (no auto-install/reboot)') {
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

Write-Log -Level Info 'Updates: done - review and restart manually when convenient, this script never forces a reboot.'
