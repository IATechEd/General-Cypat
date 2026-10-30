$ErrorActionPreference = 'Stop'
$tokens = $null; $errorsFound = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../scripts/service-config/ServiceConfig.ps1'), [ref]$tokens, [ref]$errorsFound)
if ($errorsFound) { throw 'ServiceConfig did not parse.' }
foreach ($name in 'Get-ConfigValue', 'Set-ConfigValue') {
	$fn = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
	. ([scriptblock]::Create($fn.Extent.Text))
}
$ini = @('[client]', 'local_infile=1', '[mysqld]', 'port=3306', '[other]', 'local_infile=7')
if ($null -ne (Get-ConfigValue $ini 'local_infile' -Section 'mysqld')) { throw 'Read a value outside the mysqld section.' }
$result = Set-ConfigValue $ini 'local_infile' '0' '=' -Section 'mysqld'
if (($result -join '|') -ne '[client]|local_infile=1|[mysqld]|port=3306|local_infile=0|[other]|local_infile=7') { throw 'Changed an unrelated INI section.' }
$failed = $false
try { $null = Set-ConfigValue @('[mysqld]', 'port=1', '[mysqld]', 'local_infile=1') 'local_infile' '0' '=' -Section 'mysqld' } catch { $failed = $true }
if (-not $failed) { throw 'Repeated INI sections must require manual review.' }
$ssh = @('Port 22', 'Match User alice', 'PasswordAuthentication yes')
if ($null -ne (Get-ConfigValue $ssh 'PasswordAuthentication' -StopAt '^\s*Match\s')) { throw 'Read an SSH Match-scoped directive as global.' }
$result = Set-ConfigValue $ssh 'PasswordAuthentication' 'no' ' ' -InsertBefore '^\s*Match\s'
if (($result -join '|') -ne 'Port 22|PasswordAuthentication no|Match User alice|PasswordAuthentication yes') { throw 'Modified or inserted inside an SSH Match block.' }
Write-Host 'Configuration scope checks passed.'
