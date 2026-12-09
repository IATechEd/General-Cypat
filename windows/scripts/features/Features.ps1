[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Features: removing legacy optional features.'
$null = Backup-CategoryState -Category Features

#
# Tier 1: legacy components with no place on a competition image. Each is
# only touched if currently enabled; the list of what was removed is saved
# so it can be re-enabled with Enable-WindowsOptionalFeature. Takes effect
# after a reboot (never forced here).
#
$legacy = [ordered]@{
	MicrosoftWindowsPowerShellV2Root = 'PowerShell 2.0 (no AMSI / script block logging)'
	MicrosoftWindowsPowerShellV2     = 'PowerShell 2.0 engine'
	SMB1Protocol                     = 'SMB 1.0/CIFS'
	TelnetClient                     = 'Telnet client'
	TFTP                             = 'TFTP client'
	SimpleTCP                        = 'Simple TCP/IP services (echo, daytime, chargen)'
}

$removed = @()
foreach ($name in $legacy.Keys) {
	$feature = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue
	if ($null -eq $feature -or $feature.State -ne 'Enabled') { continue }
	if ($PSCmdlet.ShouldProcess($name, 'Disable optional feature')) {
		try {
			Disable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart -ErrorAction Stop | Out-Null
			$removed += $name
			Write-Log -Level Info "Disabled feature: $name ($($legacy[$name]))"
		} catch {
			Write-Log -Level Warn "Could not disable feature ${name}: $($_.Exception.Message)"
		}
	}
}

if ($removed.Count -gt 0) {
	Write-Log -Level Warn "Disabled $($removed.Count) feature(s); changes finish at the next reboot."
}

Write-Log -Level Info 'Features: done.'
