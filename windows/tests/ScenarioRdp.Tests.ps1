# Classification only; no Windows accounts or settings are modified.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../main.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw "main.ps1 parse errors: $errors" }
$fn = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-LocalRdpName' }, $true)
if (-not $fn) { throw 'Missing RDP identity classification helper.' }
. ([scriptblock]::Create($fn.Extent.Text))
foreach ($case in @(
    @{ Value='alice'; Expected='alice' },
    @{ Value='.\alice'; Expected='alice' },
    @{ Value='DOMAIN\alice'; Expected=$null },
    @{ Value='alice@example.invalid'; Expected=$null },
    @{ Value='S-1-5-21-1-2-3-1001'; Expected=$null }
)) {
    $actual = Get-LocalRdpName -Identity $case.Value
    if ($actual -ne $case.Expected) { throw "Wrong RDP identity classification for $($case.Value)." }
}
Write-Host 'Scenario RDP identity classification checks passed.'
