# Run with: pwsh -NoProfile -File tests/PolicyRestore.Tests.ps1
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ("hardening-policy-test-{0}" -f [guid]::NewGuid())
$oldSystemRoot = $env:SystemRoot
$env:SystemRoot = $root
function global:Write-Log { param($Level, $Message) }
try {
	Import-Module (Join-Path $PSScriptRoot '../lib/PolicyFile.psm1') -Force
	$live = Join-Path $root 'System32/GroupPolicy/Machine/Registry.pol'
	$run = Join-Path $root 'run'
	$backup = Join-Path $run 'GroupPolicy/Machine-Registry.pol'
	New-Item -ItemType Directory -Force -Path (Split-Path $backup) | Out-Null
	$original = @(
		[pscustomobject]@{ Key = 'SOFTWARE\Test'; ValueName = 'Changed'; Type = 4; Data = [BitConverter]::GetBytes([uint32]1) }
		[pscustomobject]@{ Key = 'SOFTWARE\Test'; ValueName = 'Unrelated'; Type = 4; Data = [BitConverter]::GetBytes([uint32]2) }
	)
	Write-PolFile -Path $backup -Entries $original
	$current = @(
		[pscustomobject]@{ Key = 'SOFTWARE\Test'; ValueName = 'Changed'; Type = 4; Data = [BitConverter]::GetBytes([uint32]9) }
		[pscustomobject]@{ Key = 'SOFTWARE\Test'; ValueName = 'Unrelated'; Type = 4; Data = [BitConverter]::GetBytes([uint32]8) }
	)
	Write-PolFile -Path $live -Entries $current
	foreach ($category in 'LocalPolicy', 'Defender', 'Services') {
		$dir = Join-Path $run $category
		New-Item -ItemType Directory -Force -Path $dir | Out-Null
		[pscustomobject]@{ Path = 'HKLM:\SOFTWARE\Test'; Name = 'Changed' } | Export-Csv -Path (Join-Path $dir 'registry.csv') -NoTypeInformation
		Write-PolFile -Path $live -Entries $current
		Restore-PolicyFileValues -SnapshotDir $dir
		$entries = Read-PolFile -Path $live
		$changed = $entries | Where-Object ValueName -eq 'Changed'
		$other = $entries | Where-Object ValueName -eq 'Unrelated'
		if ([BitConverter]::ToUInt32($changed.Data, 0) -ne 1 -or [BitConverter]::ToUInt32($other.Data, 0) -ne 8) { throw "$category policy restore failed or overwrote unrelated changes." }
	}
	Write-Host 'Selective Group Policy restore checks passed.'
} finally {
	$env:SystemRoot = $oldSystemRoot
	Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
	Remove-Item Function:\global:Write-Log -ErrorAction SilentlyContinue
}
