$ErrorActionPreference = 'Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../scripts/service-config/ServiceConfig.ps1'),[ref]$tokens,[ref]$errors)
if ($errors) { throw "$errors" }
foreach ($name in 'Get-FirefoxPolicyChange','Set-FirefoxPolicy') {
 $fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 . ([scriptblock]::Create($fn.Extent.Text))
}
function Assert($ok,$message) { if (-not $ok) { throw $message } }
function Test-DryRun { $script:dry }
$script:dry=$false
$p=Get-FirefoxPolicyChange -Existing $null -AllowUpdates $true
Assert ($p.Changes.Count -eq 3 -and $p.Document.policies.HttpsOnlyMode -ceq 'enabled') 'Missing policies'
$p=Get-FirefoxPolicyChange '{"other":7,"policies":{"Unrelated":true,"PopupBlocking":{"Allow":["https://example.org"],"Locked":false}}}' $true
Assert ($p.Document.other -eq 7 -and $p.Document.policies.Unrelated -and $p.Document.policies.PopupBlocking.Allow[0] -eq 'https://example.org' -and $p.Document.policies.PopupBlocking.Locked -eq $false) 'Merge lost data'
$q=Get-FirefoxPolicyChange ($p.Document | ConvertTo-Json -Depth 20) $true
Assert ($q.Changes.Count -eq 0) 'Not idempotent'
$failed=$false
try { Get-FirefoxPolicyChange '{bad' $true } catch { $failed=$true }
Assert $failed 'Invalid JSON accepted'
$p=Get-FirefoxPolicyChange '{"policies":{"AppAutoUpdate":false}}' $false
Assert ($p.Changes.Count -eq 2 -and $p.Document.policies.AppAutoUpdate -eq $false) 'NoUpdates violated'
$root=Join-Path ([IO.Path]::GetTempPath()) ('firefox-test-'+[guid]::NewGuid().ToString('N'))
$backupDir=Join-Path $root 'backup'
$target=Join-Path $root 'firefox/distribution/policies.json'
Set-FirefoxPolicy $target $true -WhatIf
Assert (-not (Test-Path $root)) 'WhatIf wrote files'
$script:dry=$true
Set-FirefoxPolicy $target $true
Assert (-not (Test-Path $root)) 'Dry run wrote files'
$script:dry=$false
Set-FirefoxPolicy $target $true
Assert (Test-Path $target) 'Apply did not create policy'
$bytes=[IO.File]::ReadAllBytes($target)
Assert (-not ($bytes[0] -eq 239 -and $bytes[1] -eq 187)) 'Unexpected BOM'
Assert (@(Get-ChildItem $backupDir -Filter '*.absent').Count -eq 1) 'Missing absent backup'
$before=[IO.File]::ReadAllText($target)
Set-FirefoxPolicy $target $true
Assert ([IO.File]::ReadAllText($target) -ceq $before) 'Idempotent apply changed file'
Write-Host "Firefox policy tests passed. Fixture retained: $root"
[IO.File]::WriteAllText($target, '{"policies":{"AppAutoUpdate":false,"Other":42}}')
$original=[IO.File]::ReadAllText($target)
Set-FirefoxPolicy $target $false
$backup=Join-Path $backupDir (($target -replace '[:\\/ ]+', '_').Trim('_'))
Assert ([IO.File]::ReadAllText($backup) -ceq $original) 'Original backup differs'
[IO.File]::WriteAllText($target, '{invalid')
$failed=$false
try { Set-FirefoxPolicy $target $true } catch { $failed=$true }
Assert ($failed -and [IO.File]::ReadAllText($target) -ceq '{invalid') 'Invalid file overwritten'
