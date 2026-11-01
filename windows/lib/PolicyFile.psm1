#
# Local Group Policy registry files (PReg format):
#   C:\Windows\System32\GroupPolicy\Machine\Registry.pol  -> HKLM
#   C:\Windows\System32\GroupPolicy\User\Registry.pol     -> HKCU of every user
# Every policy refresh re-applies these over the live registry, so a value
# planted here comes back ~90 minutes (or one gpupdate) after a plain
# registry fix. Set-RegistryValue/Remove-RegistryValue call into this to
# keep the file in step whenever it manages a value they change.
#
# Format: 'PReg' + DWORD 1, then entries of UTF-16LE
#   [key;valuename;type;size;data]
# where key/valuename are null-terminated UTF-16 strings, type/size DWORDs.
#

$script:PolRoot = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\GroupPolicy' } else { $null }
$script:BackedUp = @{}

function Read-PolFile {
	param([Parameter(Mandatory)][string]$Path)
	$entries = [System.Collections.Generic.List[object]]::new()
	if (-not (Test-Path -LiteralPath $Path)) { return , $entries }
	$b = [IO.File]::ReadAllBytes($Path)
	if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { throw "Not a PReg file: $Path" }
	$i = 8
	while ($i + 1 -lt $b.Length -and $b[$i] -eq 0x5B) {   # '[' opens an entry
		$i += 2
		$fields = @()
		foreach ($n in 1..2) {                              # key, value name
			$start = $i
			while ($b[$i] -ne 0 -or $b[$i + 1] -ne 0) { $i += 2 }
			$fields += [Text.Encoding]::Unicode.GetString($b, $start, $i - $start)
			$i += 4                                          # null + ';'
		}
		$type = [BitConverter]::ToUInt32($b, $i); $i += 6   # DWORD + ';'
		$size = [BitConverter]::ToUInt32($b, $i); $i += 6   # DWORD + ';'
		$data = New-Object byte[] $size
		[Array]::Copy($b, $i, $data, 0, $size); $i += $size + 2  # data + ']'
		$entries.Add([pscustomobject]@{ Key = $fields[0]; ValueName = $fields[1]; Type = $type; Data = $data })
	}
	return , $entries
}

function Write-PolFile {
	param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyCollection()]$Entries)
	$ms = New-Object IO.MemoryStream
	$w = New-Object IO.BinaryWriter($ms)
	$w.Write([Text.Encoding]::ASCII.GetBytes('PReg')); $w.Write([uint32]1)
	$u = [Text.Encoding]::Unicode
	foreach ($e in $Entries) {
		$w.Write($u.GetBytes('[')); $w.Write($u.GetBytes($e.Key)); $w.Write([uint16]0)
		$w.Write($u.GetBytes(';')); $w.Write($u.GetBytes($e.ValueName)); $w.Write([uint16]0)
		$w.Write($u.GetBytes(';')); $w.Write([uint32]$e.Type)
		$w.Write($u.GetBytes(';')); $w.Write([uint32]$e.Data.Length)
		$w.Write($u.GetBytes(';')); $w.Write([byte[]]$e.Data)
		$w.Write($u.GetBytes(']'))
	}
	$w.Flush()
	$dir = Split-Path -Parent $Path
	if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
	[IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

function ConvertTo-PolData {
	param([string]$Type, $Value)
	switch ($Type) {
		'DWord' { return @{ Type = 4; Data = [BitConverter]::GetBytes([uint32]$Value) } }
		'QWord' { return @{ Type = 11; Data = [BitConverter]::GetBytes([uint64]$Value) } }
		'String' { return @{ Type = 1; Data = [Text.Encoding]::Unicode.GetBytes("$Value`0") } }
		'ExpandString' { return @{ Type = 2; Data = [Text.Encoding]::Unicode.GetBytes("$Value`0") } }
		'MultiString' { return @{ Type = 7; Data = [Text.Encoding]::Unicode.GetBytes((@($Value) -join "`0") + "`0`0") } }
	}
}

# Registry path -> which .pol file manages it, and the key as written there.
function Resolve-PolTarget {
	param([string]$RegistryPath)
	$p = $RegistryPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::'
	if ($p -match '^(HKLM:|Registry::HKEY_LOCAL_MACHINE)\\(.+)$') { return @{ File = Join-Path $script:PolRoot 'Machine\Registry.pol'; Key = $Matches[2] } }
	if ($p -match '^(HKCU:|Registry::HKEY_CURRENT_USER|Registry::HKEY_USERS\\S-1-5-21-[\d-]+)\\(.+)$') { return @{ File = Join-Path $script:PolRoot 'User\Registry.pol'; Key = $Matches[2] } }
	return $null
}

function Update-GptVersion {
	# Bump the machine/user half of gpt.ini's Version so the policy engine
	# treats the local GPO as changed on its next refresh.
	param([ValidateSet('Machine', 'User')][string]$Scope)
	$gpt = Join-Path $script:PolRoot 'gpt.ini'
	if (-not (Test-Path $gpt)) { return }
	$text = Get-Content -Path $gpt -Raw
	if ($text -match 'Version=(\d+)') {
		$v = [uint32]$Matches[1]
		$v = if ($Scope -eq 'Machine') { $v + 1 } else { $v + 65536 }
		($text -replace 'Version=\d+', "Version=$v") | Set-Content -Path $gpt -Encoding ASCII -NoNewline
	}
}

function Sync-AuditPolicyFile {
	# A local GPO can carry an advanced-audit file (Machine\Microsoft\Windows NT\Audit\
	# audit.csv). Every policy refresh re-applies it over the live audit policy, so an
	# empty or weak file undoes auditpol: auditing reads "No Auditing" again after one
	# gpupdate. Write the live (already hardened) settings into that file, but only when
	# it exists - without it nothing overrides the live state. The original is saved once.
	param([Parameter(Mandatory)][string]$SnapshotDir)
	if (-not $script:PolRoot) { return $false }
	$file = Join-Path $script:PolRoot 'Machine\Microsoft\Windows NT\Audit\audit.csv'
	if (-not (Test-Path -LiteralPath $file)) { return $false }
	$tmp = Join-Path ([IO.Path]::GetTempPath()) ("audit-gpo-{0}.csv" -f [guid]::NewGuid())
	try {
		auditpol /backup /file:$tmp | Out-Null
		if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $tmp)) { throw "auditpol backup failed (exit $LASTEXITCODE)." }
		$rows = @(Import-Csv -LiteralPath $tmp)
		if ($rows.Count -eq 0) { throw 'auditpol returned no audit settings.' }
		$backup = Join-Path $SnapshotDir 'gpo-audit.csv'
		if (-not (Test-Path -LiteralPath $backup)) { Copy-Item -LiteralPath $file -Destination $backup -Force -ErrorAction Stop }
		$lines = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
		foreach ($row in $rows) {
			$fields = foreach ($value in @($row.'Policy Target', $row.Subcategory, $row.'Subcategory GUID', $row.'Inclusion Setting', $row.'Exclusion Setting', $row.'Setting Value')) {
				if ("$value" -match '[,"]') { '"' + ("$value" -replace '"', '""') + '"' } else { "$value" }
			}
			$lines += ',' + ($fields -join ',')
		}
		[IO.File]::WriteAllLines($file, $lines, (New-Object Text.UTF8Encoding($false)))
		Update-GptVersion -Scope Machine
		return $true
	} finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

function Restore-AuditPolicyFile {
	param([Parameter(Mandatory)][string]$SnapshotDir)
	if (-not $script:PolRoot) { return $false }
	$backup = Join-Path $SnapshotDir 'gpo-audit.csv'
	$file = Join-Path $script:PolRoot 'Machine\Microsoft\Windows NT\Audit\audit.csv'
	if (-not (Test-Path -LiteralPath $backup) -or -not (Test-Path -LiteralPath $file)) { return $false }
	Copy-Item -LiteralPath $backup -Destination $file -Force -ErrorAction Stop
	Update-GptVersion -Scope Machine
	return $true
}

function Backup-PolFile {
	param([string]$File)
	if ($script:BackedUp[$File] -or -not (Test-Path $File)) { return }
	try {
		$dir = Join-Path (Get-StateRoot) 'GroupPolicy'
		New-Item -ItemType Directory -Path $dir -Force | Out-Null
		Copy-Item -LiteralPath $File -Destination (Join-Path $dir ("{0}-Registry.pol" -f (Split-Path -Leaf (Split-Path -Parent $File))))
		$script:BackedUp[$File] = $true
	} catch { throw "Could not back up ${File}; refusing to modify policy: $($_.Exception.Message)" }
}

function Restore-PolicyFileValues {
	param([Parameter(Mandatory)][string]$SnapshotDir)
	$csv = Join-Path $SnapshotDir 'registry.csv'
	if (-not (Test-Path -LiteralPath $csv)) { return }
	$backupDir = Join-Path (Split-Path -Parent $SnapshotDir) 'GroupPolicy'
	$rows = @(Import-Csv -LiteralPath $csv)
	foreach ($scope in 'Machine', 'User') {
		$backup = Join-Path $backupDir "$scope-Registry.pol"
		if (-not (Test-Path -LiteralPath $backup)) { continue }
		$file = Join-Path $script:PolRoot "$scope\Registry.pol"
		$original = Read-PolFile -Path $backup
		$current = Read-PolFile -Path $file
		$changed = $false
		foreach ($row in $rows) {
			$target = Resolve-PolTarget $row.Path
			if (-not $target -or $target.File -ne $file) { continue }
			$match = { param($entry) $entry.Key -eq $target.Key -and ($entry.ValueName -eq $row.Name -or $entry.ValueName -eq "**del.$($row.Name)") }
			$oldEntries = @($original | Where-Object { & $match $_ })
			# Sync only changes entries that were present in the original policy.
			if ($oldEntries.Count -eq 0) { continue }
			$kept = [System.Collections.Generic.List[object]]::new()
			foreach ($entry in $current) { if (-not (& $match $entry)) { $kept.Add($entry) } }
			foreach ($entry in $oldEntries) { $kept.Add($entry) }
			$current = $kept
			$changed = $true
		}
		if ($changed) {
			Write-PolFile -Path $file -Entries $current
			Update-GptVersion -Scope $scope
			Write-Log -Level Info "Restored matching $scope local Group Policy entries from $backup."
		}
	}
}

# Only acts when the .pol file already has an entry for this value (i.e. a
# policy is actively enforcing it) - it doesn't add new local policies.
# Mode Set: rewrite that entry with our value. Mode Remove: drop it.
function Sync-PolicyFileValue {
	param(
		[Parameter(Mandatory)][string]$RegistryPath,
		[Parameter(Mandatory)][string]$Name,
		[ValidateSet('Set', 'Remove')][string]$Mode = 'Set',
		[string]$Type,
		$Value
	)
	$target = Resolve-PolTarget $RegistryPath
	if (-not $target -or -not (Test-Path $target.File)) { return }
	try { $entries = Read-PolFile -Path $target.File } catch { Write-Log -Level Warn $_.Exception.Message; return }
	$match = { param($e) $e.Key -eq $target.Key -and ($e.ValueName -eq $Name -or $e.ValueName -eq "**del.$Name") }
	$hits = @($entries | Where-Object { & $match $_ })
	if ($hits.Count -eq 0) { return }
	Backup-PolFile $target.File
	$kept = [System.Collections.Generic.List[object]]::new()
	foreach ($e in $entries) { if (-not (& $match $e)) { $kept.Add($e) } }
	if ($Mode -eq 'Set') {
		$d = ConvertTo-PolData -Type $Type -Value $Value
		$kept.Add([pscustomobject]@{ Key = $target.Key; ValueName = $Name; Type = $d.Type; Data = $d.Data })
	}
	Write-PolFile -Path $target.File -Entries $kept
	Update-GptVersion -Scope $(if ($target.File -like '*\Machine\*') { 'Machine' } else { 'User' })
	Write-Log -Level Info "Local Group Policy file also enforced $($target.Key)\$Name - updated ($Mode) so a policy refresh won't undo the fix."
}

Export-ModuleMember -Function Sync-AuditPolicyFile, Restore-AuditPolicyFile, Read-PolFile, Write-PolFile, Sync-PolicyFileValue, Restore-PolicyFileValues
