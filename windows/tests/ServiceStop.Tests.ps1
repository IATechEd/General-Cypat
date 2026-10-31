# Test bounded service stopping without touching real services or processes.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../lib/Common.psm1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw "Common module parse errors: $errors" }
$fn = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Stop-ServiceBounded' }, $true)
if (-not $fn) { throw 'Missing bounded service stop helper.' }
. ([scriptblock]::Create($fn.Extent.Text))
function Get-Service { param($Name, $ErrorAction) if ($script:present) { [pscustomobject]@{ Status = $script:status } } }
function sc.exe { if ($script:stopWorks) { $script:status = 'Stopped' } }
function Start-Sleep { param($Seconds) }
function Stop-Process { throw 'Unexpected process termination' }
function Write-Log { param($Level, $Message) $script:lastLog = $Message }
$script:present = $true; $script:status = 'Running'; $script:stopWorks = $false; $script:lastLog = ''
if (Stop-ServiceBounded -Name 'SharedService' -Seconds 2 -KillIfStuck) { throw 'A stalled service must not report success.' }
if ($script:lastLog -notmatch 'left running for manual review') { throw 'Stalled service must be reported.' }
$script:status = 'Running'; $script:stopWorks = $true
if (-not (Stop-ServiceBounded -Name 'NormalService' -Seconds 2 -KillIfStuck)) { throw 'A normal stop should still succeed.' }
$script:present = $false
if (-not (Stop-ServiceBounded -Name 'AbsentService' -Seconds 2)) { throw 'An absent service should not block the caller.' }
Write-Host 'Bounded service stop safety checks passed.'

# A failed stop must not be reported as a completed restart.
$serviceConfig = Join-Path $PSScriptRoot '../scripts/service-config/ServiceConfig.ps1'
$tokens = $null; $errors = $null
$configAst = [Management.Automation.Language.Parser]::ParseFile($serviceConfig, [ref]$tokens, [ref]$errors)
if ($errors) { throw "ServiceConfig parse errors: $errors" }
$restartFn = $configAst.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Restart-ServiceIfRunning' }, $true)
if (-not $restartFn) { throw 'Missing service restart helper.' }
. ([scriptblock]::Create($restartFn.Extent.Text))
function Stop-ServiceBounded { param($Name, $Seconds) return $script:boundedStopWorks }
function Start-Service { param($Name, $ErrorAction) $script:starts++ }
$script:present = $true; $script:status = 'Running'; $script:starts = 0; $script:boundedStopWorks = $false
$failed = $false
try { Restart-ServiceIfRunning 'SharedService' } catch { $failed = $true }
if (-not $failed -or $script:starts -ne 0) { throw 'A stalled service must not be started again or reported as restarted.' }
$script:boundedStopWorks = $true
Restart-ServiceIfRunning 'NormalService'
if ($script:starts -ne 1) { throw 'A successful stop should still permit a normal restart.' }
Write-Host 'Service restart safety checks passed.'
