# Run with: pwsh -NoProfile -File tests/State.Tests.ps1
$ErrorActionPreference = 'Stop'
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ("hardening-test-{0}" -f [guid]::NewGuid())
$oldTemp = $env:TEMP
$env:TEMP = $testRoot
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
function global:Write-Log { param($Level, $Message) }
function global:secedit {
	$script:LASTEXITCODE = if ($global:failExport) { 1 } else { 0 }
	$global:LASTEXITCODE = $script:LASTEXITCODE
	if (-not $global:failExport) {
		$index = [Array]::IndexOf($args, '/cfg')
		Set-Content -LiteralPath $args[$index + 1] -Value '[Privilege Rights]'
	}
}
function global:auditpol {
	$global:LASTEXITCODE = if ($global:failExport) { 1 } else { 0 }
	if (-not $global:failExport) {
		$fileArg = $args | Where-Object { $_ -like '/file:*' } | Select-Object -First 1
		Set-Content -LiteralPath $fileArg.Substring(6) -Value 'audit snapshot'
	}
}
function global:netsh {
	$global:LASTEXITCODE = if ($global:failExport) { 1 } else { 0 }
	if (-not $global:failExport) { Set-Content -LiteralPath $args[-1] -Value 'firewall snapshot' }
}
try {
	Import-Module (Join-Path $PSScriptRoot '../lib/State.psm1') -Force
	Set-StateRoot -Path (Join-Path $testRoot 'run')
	foreach ($case in @(@('LocalPolicy', 'secedit.inf'), @('AuditPolicy', 'auditpol.csv'), @('Firewall', 'firewall.wfw'))) {
		$global:failExport = $false
		$dir = Backup-CategoryState -Category $case[0]
		if (-not (Test-Path (Join-Path $dir $case[1]))) { throw "$($case[0]) snapshot was not saved." }
		$global:failExport = $true
		$failed = $false
		try { $null = Backup-CategoryState -Category $case[0] } catch { $failed = $true }
		if (-not $failed) { throw "A failed $($case[0]) export must stop the category." }
	}
	Write-Host 'Policy, audit and firewall snapshot checks passed.'
} finally {
	$env:TEMP = $oldTemp
	Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
	Remove-Item Function:\global:secedit, Function:\global:auditpol, Function:\global:netsh, Function:\global:Write-Log -ErrorAction SilentlyContinue
}
