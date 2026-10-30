# Simulated preview; no network, update or system operations are performed.
$ErrorActionPreference = 'Stop'
$global:cypatMutations = [System.Collections.Generic.List[string]]::new()
function Write-Log { param($Level, $Message) }
function Get-ScenarioReadmeText { param([switch]$NoOpen) '' }
function Test-ReadmeForbidsUpdates { param($Text) $false }
function Test-DryRun { $true }
function Confirm-Action { param($Question) $true }
function Set-RegistryValue { param($Path, $Name, $Type, $Value) }
function reagentc {
	if ($args -contains '/enable') { $global:cypatMutations.Add('reagentc enable') }
	else { 'Windows RE status: Disabled' }
}
function Get-Command { param($Name) [pscustomobject]@{ Source = 'winget.exe' } }
function winget.exe { $global:cypatMutations.Add('winget') }
function Start-Process { $global:cypatMutations.Add('process') }
function Get-WindowsUpdate { $global:cypatMutations.Add('updates') }
$Scenario = @{ NoUpdates = $false }
& (Join-Path $PSScriptRoot '../scripts/updates-and-cleanup/UpdatesCleanup.ps1')
if ($global:cypatMutations.Count) { throw "Preview invoked update operations: $($global:cypatMutations -join ', ')" }
Write-Host 'Update preview mutation checks passed.'
