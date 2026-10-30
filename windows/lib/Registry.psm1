#
# Snapshot rows record the value's *previous* kind and data so a restore puts
# back exactly what was there. MultiString entries are joined with newlines
# (CSV quotes them), Binary as comma-separated bytes.
#
function Save-RegistrySnapshot {
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][string]$Name,
		[Parameter(Mandatory)][string]$DefaultType,
		[Parameter(Mandatory)][string]$SnapshotDir
	)
	if (-not (Test-Path $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }
	$oldValue = ''
	$hadValue = $false
	$type = $DefaultType
	if (Test-Path $Path) {
		$key = Get-Item -Path $Path
		if ($key.GetValueNames() -contains $Name) {
			$hadValue = $true
			$type = $key.GetValueKind($Name).ToString()
			$raw = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
			$oldValue = switch ($type) {
				'MultiString' { $raw -join "`n" }
				'Binary' { $raw -join ',' }
				default { "$raw" }
			}
		}
	}
	[pscustomobject]@{
		Path     = $Path
		Name     = $Name
		Type     = $type
		OldValue = $oldValue
		HadValue = $hadValue
	} | Export-Csv -Path (Join-Path $SnapshotDir 'registry.csv') -NoTypeInformation -Append
}

function Set-RegistryValue {
	[CmdletBinding(SupportsShouldProcess)]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][string]$Name,
		[Parameter(Mandatory)][ValidateSet('DWord', 'QWord', 'String', 'ExpandString', 'MultiString')][string]$Type,
		[Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()]$Value,
		[string]$SnapshotDir
	)
	if (Test-DryRun) { Write-Host "What if: Set $Path\$Name ($Type) = $Value"; return }
	if ($SnapshotDir) { Save-RegistrySnapshot -Path $Path -Name $Name -DefaultType $Type -SnapshotDir $SnapshotDir }
	if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set $Type = $Value")) {
		if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
		New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
		# If local Group Policy enforces this value, fix it there too or the
		# next policy refresh puts the old value back.
		Sync-PolicyFileValue -RegistryPath $Path -Name $Name -Mode Set -Type $Type -Value $Value
	}
}

# Deletes a value (e.g. a planted policy that disables a protection). No-op if
# it isn't there, so callers don't need to check first.
function Remove-RegistryValue {
	[CmdletBinding(SupportsShouldProcess)]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][string]$Name,
		[string]$SnapshotDir
	)
	if (-not (Test-Path $Path)) { return $false }
	if ((Get-Item -Path $Path).GetValueNames() -notcontains $Name) { return $false }
	# Returns $false under dry-run so callers don't log "Removed ...".
	if (Test-DryRun) { Write-Host "What if: Remove $Path\$Name"; return $false }
	if ($SnapshotDir) { Save-RegistrySnapshot -Path $Path -Name $Name -DefaultType 'String' -SnapshotDir $SnapshotDir }
	if ($PSCmdlet.ShouldProcess("$Path\$Name", 'Remove value')) {
		Remove-ItemProperty -Path $Path -Name $Name -Force
		Sync-PolicyFileValue -RegistryPath $Path -Name $Name -Mode Remove
	}
	return $true
}

function Restore-RegistryValues {
	param([Parameter(Mandatory)][string]$SnapshotDir)
	$file = Join-Path $SnapshotDir 'registry.csv'
	if (-not (Test-Path $file)) { return }
	# Reverse order: if a value was written twice in one run, the first row
	# holds the true original and must be applied last.
	$rows = @(Import-Csv $file)
	[array]::Reverse($rows)
	foreach ($row in $rows) {
		if ($row.HadValue -eq 'True') {
			$value = switch ($row.Type) {
				'MultiString' { [string[]]@($row.OldValue -split "`r?`n" | Where-Object { $_ -ne '' }) }
				'Binary' { [byte[]]@($row.OldValue -split ',' | Where-Object { $_ -ne '' } | ForEach-Object { [byte]$_ }) }
				default { $row.OldValue }
			}
			if (-not (Test-Path $row.Path)) { New-Item -Path $row.Path -Force | Out-Null }
			New-ItemProperty -Path $row.Path -Name $row.Name -Value $value -PropertyType $row.Type -Force | Out-Null
		} else {
			Remove-ItemProperty -Path $row.Path -Name $row.Name -ErrorAction SilentlyContinue
		}
	}
	Restore-PolicyFileValues -SnapshotDir $SnapshotDir
}

Export-ModuleMember -Function Set-RegistryValue, Remove-RegistryValue, Restore-RegistryValues
