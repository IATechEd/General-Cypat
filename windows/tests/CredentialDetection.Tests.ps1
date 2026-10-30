# Pure heuristic checks; no filesystem scanning or credentials in logs.
$ErrorActionPreference = 'Stop'
$tokens = $null; $parseErrors = $null
$path = Join-Path $PSScriptRoot '../scripts/audit/SystemAudit.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw 'SystemAudit did not parse.' }
$fn = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-PossiblePlaintextCredential' }, $true)
if (-not $fn) { throw 'Credential detection function is missing.' }
. ([scriptblock]::Create($fn.Extent.Text))
foreach ($case in @(
	@('password = E7!something', $true),
	@('{"password":"sample-value"}', $true),
	@('<Password>storedvalue</Password>', $true),
	@('password =', $false),
	@('password = ${SECRET}', $false),
	@('password = ********', $false),
	@('password = false', $false),
	@('password policy enabled', $false),
	@('username = alice', $false)
)) {
	if ((Test-PossiblePlaintextCredential -Text $case[0]) -ne $case[1]) { throw 'Credential detection returned an unexpected result.' }
}
Write-Host 'Credential detection checks passed.'
