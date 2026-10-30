$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('audit-policy-' + [guid]::NewGuid())
$oldTemp = $env:TEMP; $env:TEMP = $root
New-Item -ItemType Directory -Path $root | Out-Null
function Enable-RequiredService { param($Name) }
function Test-DryRun { $false }
function Get-Service { param($Name, $ErrorAction) [pscustomobject]@{ Status = $global:eventState } }
function Backup-CategoryState { param($Category) $root }
function Write-Log { param($Level, $Message) }
function Set-RegistryValue { param($Path, $Name, $Type, $Value) $global:auditMutations++ }
function auditpol { $global:auditMutations++; $global:LASTEXITCODE = 0 }
function wevtutil {
	if ($args[0] -eq 'epl') {
		if ($global:exportFails) { $global:LASTEXITCODE = 5; Write-Error 'Export denied'; return }
		Set-Content -LiteralPath $args[2] -Value 'event log snapshot'
	} else { $global:auditMutations++ }
	$global:LASTEXITCODE = 0
}
try {
	foreach ($mode in 'stopped', 'export-fails', 'success') {
		$global:eventState = if ($mode -eq 'stopped') { 'Stopped' } else { 'Running' }
		$global:exportFails = $mode -eq 'export-fails'; $global:auditMutations = 0; $failed = $false
		try { & (Join-Path $PSScriptRoot '../scripts/audit-policy/AuditPolicy.ps1') } catch { $failed = $true }
		if ($mode -eq 'success') {
			if ($failed -or $global:auditMutations -eq 0 -or -not (Test-Path (Join-Path $root 'Security-before.evtx'))) { throw 'Safe audit changes did not complete after preserving the log.' }
		} elseif (-not $failed -or $global:auditMutations -ne 0) { throw "Audit settings changed without a preserved Security log: $mode" }
	}
	Write-Host 'Audit event-log safety checks passed.'
} finally { $env:TEMP = $oldTemp; Remove-Item -LiteralPath $root -Recurse -Force }
