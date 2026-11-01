# Mock test: the local GPO audit file must carry the hardened audit settings (so a policy
# refresh keeps them) and be restorable. Runs on Linux pwsh and Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
function Assert-True { param($Condition, $Message) if (-not $Condition) { throw $Message } }
Import-Module (Join-Path $PSScriptRoot '../lib/PolicyFile.psm1') -Force -DisableNameChecking
$mod = Get-Module PolicyFile
$root = Join-Path ([IO.Path]::GetTempPath()) ('apf-' + [guid]::NewGuid())
$audit = Join-Path $root 'Machine/Microsoft/Windows NT/Audit'
$snap = Join-Path $root 'snap'
New-Item -ItemType Directory -Path $audit, $snap -Force | Out-Null
try {
	& $mod { param($r) $script:PolRoot = $r } $root
	$header = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'
	$file = Join-Path $audit 'audit.csv'
	Set-Content -LiteralPath $file -Value $header
	Set-Content -LiteralPath (Join-Path $root 'gpt.ini') -Value @('[General]', 'Version=720955') -NoNewline
	function global:auditpol {
		$path = ($args | Where-Object { "$_" -like '/file:*' }) -replace '^/file:', ''
		if ($global:auditpolFails) { $global:LASTEXITCODE = 1; return }
		Set-Content -LiteralPath $path -Value @($header, 'HOST,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3', 'HOST,System,"File, Share",{0CCE9224-69AE-11D9-BED3-505054503030},Success,,1')
		$global:LASTEXITCODE = 0
	}
	$global:LASTEXITCODE = 0; $global:auditpolFails = $false
	Assert-True (Sync-AuditPolicyFile -SnapshotDir $snap) 'Sync must report it rewrote the file.'
	$lines = @(Get-Content -LiteralPath $file)
	Assert-True ($lines.Count -eq 3 -and $lines[0] -eq $header) 'Header and two data rows expected.'
	Assert-True ($lines[1] -eq ',System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3') 'Rows must have a blank machine name and the live setting.'
	Assert-True ($lines[2] -match '^,System,"File, Share",') 'Values containing commas must be quoted.'
	Assert-True ((Get-Content -LiteralPath (Join-Path $root 'gpt.ini') -Raw) -match 'Version=720956') 'gpt.ini machine version must be bumped.'
	Assert-True ((Get-Content -LiteralPath (Join-Path $snap 'gpo-audit.csv') -Raw).Trim() -eq $header) 'The original file must be saved.'
	# A second sync keeps the FIRST backup.
	Assert-True (Sync-AuditPolicyFile -SnapshotDir $snap) 'Second sync should succeed.'
	Assert-True ((Get-Content -LiteralPath (Join-Path $snap 'gpo-audit.csv') -Raw).Trim() -eq $header) 'The original backup must not be overwritten.'
	# Restore puts the original back.
	Assert-True (Restore-AuditPolicyFile -SnapshotDir $snap) 'Restore must report success.'
	Assert-True ((Get-Content -LiteralPath $file -Raw).Trim() -eq $header) 'Restore must bring back the original audit file.'
	# No GPO audit file: nothing to override, nothing written.
	Remove-Item -LiteralPath $file -Force
	Assert-True (-not (Sync-AuditPolicyFile -SnapshotDir $snap)) 'Without a GPO audit file there is nothing to sync.'
	Assert-True (-not (Test-Path -LiteralPath $file)) 'No audit file may be created when none existed.'
	# auditpol failure: throw and leave the file alone.
	Set-Content -LiteralPath $file -Value $header
	$global:auditpolFails = $true
	$threw = $false; try { Sync-AuditPolicyFile -SnapshotDir $snap } catch { $threw = $true }
	Assert-True $threw 'An auditpol failure must surface.'
	Assert-True ((Get-Content -LiteralPath $file -Raw).Trim() -eq $header) 'A failed sync must leave the file untouched.'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item function:global:auditpol -ErrorAction SilentlyContinue }
Write-Host 'GPO audit file sync checks passed.'
