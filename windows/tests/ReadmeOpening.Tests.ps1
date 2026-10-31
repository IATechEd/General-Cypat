# Test the actual README reader without launching a viewer or accessing files.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../lib/Readme.psm1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw "Readme module parse errors: $errors" }
$fn = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-ScenarioReadmeText' }, $true)
if (-not $fn) { throw 'Missing README reader.' }
. ([scriptblock]::Create($fn.Extent.Text))
function Find-ScenarioReadme { [pscustomobject]@{ Extension='.pdf'; Name='Scenario.pdf'; FullName='C:\Scenario.pdf' } }
function Write-Log { param($Level, $Message) }
function Invoke-Item { param($Path) $global:opened += $Path }
$global:opened = @()
$null = Get-ScenarioReadmeText -NoOpen
if ($global:opened.Count -ne 0) { throw 'NoOpen must not launch a PDF handler.' }
$null = Get-ScenarioReadmeText
if ($global:opened.Count -ne 1) { throw 'Interactive PDF opening must remain available.' }
Write-Host 'README PDF opening checks passed.'
