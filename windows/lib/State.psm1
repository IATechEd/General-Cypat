$script:StateRoot = $null

function Set-StateRoot {
	param([Parameter(Mandatory)][string]$Path)
	if (-not (Test-Path $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
	$script:StateRoot = $Path
}

function Get-StateRoot {
	if (-not $script:StateRoot) { throw 'State root not set. Call Set-StateRoot first.' }
	return $script:StateRoot
}

function Backup-CategoryState {
	param(
		[Parameter(Mandatory)][ValidateSet('LocalPolicy', 'AuditPolicy', 'Firewall', 'Services', 'AdminTemplates', 'Defender', 'Accounts', 'Features')][string]$Category
	)
	if (-not $script:StateRoot) { throw 'State root not set. Call Set-StateRoot first.' }
	$dir = Join-Path $script:StateRoot $Category
	New-Item -ItemType Directory -Path $dir -Force | Out-Null
	switch ($Category) {
		'LocalPolicy' {
			secedit /export /cfg (Join-Path $dir 'secedit.inf') /quiet | Out-Null
		}
		'AuditPolicy' {
			# auditpol can't write to a UNC path (state\ on a VM shared folder
			# silently got no backup), so stage it in local temp.
			$tmp = Join-Path $env:TEMP "auditpol-$PID.csv"
			auditpol /backup /file:$tmp | Out-Null
			if (Test-Path $tmp) {
				Move-Item -Path $tmp -Destination (Join-Path $dir 'auditpol.csv') -Force
			} else {
				Write-Log -Level Warn 'auditpol /backup produced no file - AuditPolicy rollback snapshot is missing.'
			}
		}
		'Firewall' {
			netsh advfirewall export (Join-Path $dir 'firewall.wfw') | Out-Null
		}
		'Services' {
			# StartType round-trips as Automatic even for "Automatic (Delayed
			# Start)" - Get-Service doesn't expose the delayed flag, so a
			# restore can silently drop delayed-start on a handful of services.
			Get-Service | Select-Object Name, StartType, Status |
				Export-Csv -Path (Join-Path $dir 'services.csv') -NoTypeInformation
		}
		'AdminTemplates' {
			# No native export for this category - Set-RegistryValue captures
			# each key it touches into registry.csv inside this directory.
		}
		'Defender' {
			# Reference copy only (Set-MpPreference has no import). Policy
			# values this category removes/sets are captured in registry.csv.
			Get-MpPreference -ErrorAction SilentlyContinue |
				Select-Object -Property * -ExcludeProperty Cim* |
				ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $dir 'mppreference.json')
		}
		'Features' {
			# Reference copy - re-enable anything removed with
			# Enable-WindowsOptionalFeature -Online -FeatureName <name>.
			Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue | Where-Object State -eq 'Enabled' |
				Select-Object -ExpandProperty FeatureName | Set-Content -Path (Join-Path $dir 'enabled-features.txt')
		}
		'Accounts' {
			# Reference copy only - account changes are undone by hand.
			Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, UserMayChangePassword, SID |
				Export-Csv -Path (Join-Path $dir 'users.csv') -NoTypeInformation
		}
	}
	Write-Log -Level Info "Captured $Category state to $dir"
	return $dir
}

function Restore-CategoryState {
	param(
		[Parameter(Mandatory)][ValidateSet('LocalPolicy', 'AuditPolicy', 'Firewall', 'Services', 'AdminTemplates', 'Defender', 'Accounts', 'Features')][string]$Category,
		[Parameter(Mandatory)][string]$SnapshotDir
	)
	switch ($Category) {
		{ $_ -in 'AdminTemplates', 'Defender', 'Accounts' } {
			Restore-RegistryValues -SnapshotDir $SnapshotDir
		}
		'LocalPolicy' {
			$file = Join-Path $SnapshotDir 'secedit.inf'
			secedit /configure /db "$env:windir\Security\Database\secedit.sdb" /cfg $file /overwrite /quiet | Out-Null
		}
		'AuditPolicy' {
			$tmp = Join-Path $env:TEMP "auditpol-restore-$PID.csv"
			Copy-Item -Path (Join-Path $SnapshotDir 'auditpol.csv') -Destination $tmp -Force
			auditpol /restore /file:$tmp | Out-Null
			Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
		}
		'Firewall' {
			netsh advfirewall import (Join-Path $SnapshotDir 'firewall.wfw') | Out-Null
		}
		'Services' {
			Restore-RegistryValues -SnapshotDir $SnapshotDir
			Import-Csv (Join-Path $SnapshotDir 'services.csv') | ForEach-Object {
				try {
					Set-Service -Name $_.Name -StartupType $_.StartType -ErrorAction Stop
				} catch {
					Write-Log -Level Warn "Could not restore service '$($_.Name)' to '$($_.StartType)': $($_.Exception.Message)"
				}
			}
		}
	}
	Write-Log -Level Warn "Restored $Category state from $SnapshotDir"
}

Export-ModuleMember -Function Set-StateRoot, Get-StateRoot, Backup-CategoryState, Restore-CategoryState
