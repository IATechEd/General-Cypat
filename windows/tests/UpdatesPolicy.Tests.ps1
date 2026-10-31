# Mocked update-policy checks; no update or registry operations are performed.
$ErrorActionPreference = 'Stop'
$global:changes = @()
function Write-Log { param($Level, $Message) }
function Get-ScenarioReadmeText { param([switch]$NoOpen) '' }
function Test-ReadmeForbidsUpdates { param($Text) $global:readmeForbidsUpdates }
function Test-DryRun { $global:preview }
function Confirm-Action { param($Question) $false }
function Set-RegistryValue { param($Path, $Name, $Type, $Value) $global:changes += [pscustomobject]@{ Name = $Name; Value = $Value } }
function reagentc { 'Windows RE status: Enabled' }
function Get-Command { param($Name) $null }
function Get-ChildItem { param($Path, $Filter, [switch]$Recurse, $Depth, $ErrorAction) $null }
function Start-Process { throw 'Unexpected installer launch.' }
function Get-WindowsUpdate { throw 'Unexpected update download.' }
$Scenario = @{ NoUpdates = $false }
$global:preview = $false; $global:readmeForbidsUpdates = $false
& (Join-Path $PSScriptRoot '../scripts/updates-and-cleanup/UpdatesCleanup.ps1')
$automatic = @($global:changes | Where-Object Name -eq 'NoAutoUpdate')
$options = @($global:changes | Where-Object Name -eq 'AUOptions')
if ($automatic.Count -ne 1 -or $automatic[0].Value -ne 0 -or $options.Count -ne 1 -or $options[0].Value -ne 3) { throw 'Update policy must enable automatic downloads with installation notification.' }
foreach ($reason in 'scenario', 'readme', 'preview') {
    $global:changes = @(); $global:readmeForbidsUpdates = $reason -eq 'readme'; $Scenario.NoUpdates = $reason -eq 'scenario'; $global:preview = $reason -eq 'preview'
    if ($reason -eq 'preview') { & (Join-Path $PSScriptRoot '../scripts/updates-and-cleanup/UpdatesCleanup.ps1') -WhatIf }
    else { & (Join-Path $PSScriptRoot '../scripts/updates-and-cleanup/UpdatesCleanup.ps1') }
    if ($global:changes.Count) { throw "$reason must not modify update settings." }
}
Write-Host 'Update policy and preview checks passed.'
