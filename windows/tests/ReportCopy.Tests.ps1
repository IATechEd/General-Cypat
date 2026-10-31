# Ensure preview reports never overwrite an existing desktop file.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../main.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw "main.ps1 parse errors: $errors" }
$fn = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Copy-ReviewReportSafely' }, $true)
if (-not $fn) { throw 'Missing safe report copy helper.' }
. ([scriptblock]::Create($fn.Extent.Text))
$dir = Join-Path ([IO.Path]::GetTempPath()) ('cypat-report-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $src = Join-Path $dir 'source.html'; $first = Join-Path $dir 'Hardening Review.html'; $second = Join-Path $dir 'Hardening Review (1).html'
    [IO.File]::WriteAllText($src, 'new report'); [IO.File]::WriteAllText($first, 'existing file'); [IO.File]::WriteAllText($second, 'older report')
    $copy = Copy-ReviewReportSafely -Source $src -Desktop $dir
    if ([IO.File]::ReadAllText($first) -ne 'existing file' -or [IO.File]::ReadAllText($second) -ne 'older report') { throw 'Existing desktop files were overwritten.' }
    if ([IO.Path]::GetFileName($copy) -ne 'Hardening Review (2).html' -or [IO.File]::ReadAllText($copy) -ne 'new report') { throw 'New report copy was not written to a distinct file.' }
} finally { Remove-Item -LiteralPath $dir -Recurse -Force }
Write-Host 'Report copy preservation checks passed.'
