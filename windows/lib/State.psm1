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
		[Parameter(Mandatory)][ValidateSet('LocalPolicy', 'AuditPolicy', 'Firewall', 'Services', 'AdminTemplates', 'CisBaseline', 'Defender', 'Accounts', 'Features')][string]$Category
	)
	if (-not $script:StateRoot) { throw 'State root not set. Call Set-StateRoot first.' }
	$dir = Join-Path $script:StateRoot $Category
	New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null
	switch ($Category) {
		'LocalPolicy' {
			# Stage locally because state may reside on a shared folder.
			$tmp = Join-Path $env:TEMP ("hardening-policy-{0}.inf" -f [guid]::NewGuid())
			try {
				secedit /export /cfg $tmp /quiet | Out-Null
				if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmp)) { throw "secedit export failed (exit $LASTEXITCODE); LocalPolicy will not run without a snapshot." }
				Copy-Item -LiteralPath $tmp -Destination (Join-Path $dir 'secedit.inf') -Force -WhatIf:$false -ErrorAction Stop
			} finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false }
		}
		'AuditPolicy' {
			# auditpol can't write to a UNC path (state\ on a VM shared folder
			# silently got no backup), so stage it in local temp.
			$tmp = Join-Path $env:TEMP ("hardening-audit-{0}.csv" -f [guid]::NewGuid())
			try {
				auditpol /backup /file:$tmp | Out-Null
				if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmp)) { throw "auditpol backup failed (exit $LASTEXITCODE); AuditPolicy will not run without a snapshot." }
				Copy-Item -LiteralPath $tmp -Destination (Join-Path $dir 'auditpol.csv') -Force -WhatIf:$false -ErrorAction Stop
			} finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false }
		}
		'Firewall' {
			$tmp = Join-Path $env:TEMP ("hardening-firewall-{0}.wfw" -f [guid]::NewGuid())
			try {
				netsh advfirewall export $tmp | Out-Null
				if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmp)) { throw "firewall export failed (exit $LASTEXITCODE); Firewall will not run without a snapshot." }
				Copy-Item -LiteralPath $tmp -Destination (Join-Path $dir 'firewall.wfw') -Force -WhatIf:$false -ErrorAction Stop
			} finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false }
		}
		'Services' {
			# StartType round-trips as Automatic even for "Automatic (Delayed
			# Start)" - Get-Service doesn't expose the delayed flag, so a
			# restore can silently drop delayed-start on a handful of services.
			Get-Service | Select-Object Name, StartType, Status |
				Export-Csv -Path (Join-Path $dir 'services.csv') -NoTypeInformation -WhatIf:$false
		}
		{ $_ -in 'AdminTemplates', 'CisBaseline' } {
			# No native export for these categories - Set-RegistryValue captures
			# each key it touches into registry.csv inside this directory.
		}
		'Defender' {
			# Reference copy only (Set-MpPreference has no import). Policy
			# values this category removes/sets are captured in registry.csv.
			Get-MpPreference -ErrorAction SilentlyContinue |
				Select-Object -Property * -ExcludeProperty Cim* |
				ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $dir 'mppreference.json') -WhatIf:$false
		}
		'Features' {
			# Reference copy - re-enable anything removed with
			# Enable-WindowsOptionalFeature -Online -FeatureName <name>.
			Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue | Where-Object State -eq 'Enabled' |
				Select-Object -ExpandProperty FeatureName | Set-Content -Path (Join-Path $dir 'enabled-features.txt') -WhatIf:$false
		}
		'Accounts' {
			# Reference copy only - account changes are undone by hand.
			Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, UserMayChangePassword, SID |
				Export-Csv -Path (Join-Path $dir 'users.csv') -NoTypeInformation -WhatIf:$false
		}
	}
	Write-Log -Level Info "Captured $Category state to $dir"
	return $dir
}

function New-ClearedRightsInf {
	# A run can grant a user right that was empty at snapshot time. secedit omits
	# empty rights from exports, so the snapshot never mentions it and
	# `secedit /configure` would leave the grant behind. Add an explicit empty
	# 'Right = ' line for every right present now but absent from the snapshot.
	param([Parameter(Mandatory)][string]$SnapshotInf, [Parameter(Mandatory)][string]$WorkDir)
	$current = Join-Path $WorkDir 'current-rights.inf'
	secedit /export /cfg $current /areas USER_RIGHTS /quiet | Out-Null
	if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $current)) {
		Write-Log -Level Warn 'Could not export current user rights; rights added since the snapshot may remain.'
		return $SnapshotInf
	}
	$rightNames = {
		param($path)
		$names = @(); $in = $false
		foreach ($line in Get-Content -LiteralPath $path) {
			if ($line -match '^\s*\[(.+)\]\s*$') { $in = $Matches[1] -eq 'Privilege Rights'; continue }
			if ($in -and $line -match '^\s*(Se\w+)\s*=') { $names += $Matches[1] }
		}
		return $names
	}
	$inSnapshot = @(& $rightNames $SnapshotInf)
	$extra = @(& $rightNames $current | Where-Object { $_ -notin $inSnapshot })
	if ($extra.Count -eq 0) { return $SnapshotInf }
	$lines = @(Get-Content -LiteralPath $SnapshotInf)
	$header = [array]::IndexOf(@($lines | ForEach-Object { $_.Trim() }), '[Privilege Rights]')
	$clear = @($extra | ForEach-Object { "$_ = " })
	if ($header -ge 0) { $lines = @($lines[0..$header]) + $clear + @($(if ($header + 1 -lt $lines.Count) { $lines[($header + 1)..($lines.Count - 1)] })) }
	else { $lines = $lines + '[Privilege Rights]' + $clear }
	$out = Join-Path $WorkDir 'restore.inf'
	Set-Content -LiteralPath $out -Value $lines -Encoding Unicode
	Write-Log -Level Info "Clearing user rights added since the snapshot: $($extra -join ', ')"
	return $out
}

function Restore-CategoryState {
	param(
		[Parameter(Mandatory)][ValidateSet('LocalPolicy', 'AuditPolicy', 'Firewall', 'Services', 'AdminTemplates', 'CisBaseline', 'Defender', 'Accounts', 'Features')][string]$Category,
		[Parameter(Mandatory)][string]$SnapshotDir
	)
	switch ($Category) {
		{ $_ -in 'AdminTemplates', 'CisBaseline', 'Defender', 'Accounts' } {
			Restore-RegistryValues -SnapshotDir $SnapshotDir
		}
		'LocalPolicy' {
			$file = Join-Path $SnapshotDir 'secedit.inf'
			if (-not (Test-Path -LiteralPath $file)) { throw "Missing LocalPolicy snapshot: $file" }
			$work = Join-Path $env:TEMP ("hardening-restore-{0}" -f [guid]::NewGuid())
			New-Item -ItemType Directory -Path $work -Force | Out-Null
			$db = Join-Path $work 'restore.sdb'
			try {
				$cfg = New-ClearedRightsInf -SnapshotInf $file -WorkDir $work
				secedit /configure /db $db /cfg $cfg /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
				if ($LASTEXITCODE -ne 0) { throw "LocalPolicy restore failed (secedit exit $LASTEXITCODE)." }
				Restore-RegistryValues -SnapshotDir $SnapshotDir
			} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
		}
		'AuditPolicy' {
			$tmp = Join-Path $env:TEMP "auditpol-restore-$PID.csv"
			Copy-Item -Path (Join-Path $SnapshotDir 'auditpol.csv') -Destination $tmp -Force
			auditpol /restore /file:$tmp | Out-Null
			if ($LASTEXITCODE -ne 0) { throw "AuditPolicy restore failed (auditpol exit $LASTEXITCODE)." }
			Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
			# Put back the local GPO audit file too, if the run replaced it.
			try { $null = Restore-AuditPolicyFile -SnapshotDir $SnapshotDir } catch { Write-Log -Level Warn "Could not restore the local GPO audit file: $($_.Exception.Message)" }
		}
		'Firewall' {
			netsh advfirewall import (Join-Path $SnapshotDir 'firewall.wfw') | Out-Null
			if ($LASTEXITCODE -ne 0) { throw "Firewall restore failed (netsh exit $LASTEXITCODE)." }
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
