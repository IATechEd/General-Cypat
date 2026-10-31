# Mode state is shared through the imported Common module.
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/Common.psm1') -Force
Set-Unattended -Enabled $true
Set-DryRun -Enabled $true
if (-not (Test-Unattended) -or -not (Test-DryRun)) { throw 'Enabled modes were not visible through the module.' }
Set-Unattended -Enabled $false
Set-DryRun -Enabled $false
if ((Test-Unattended) -or (Test-DryRun)) { throw 'Disabled modes were not visible through the module.' }
Write-Host 'Common mode state checks passed.'
