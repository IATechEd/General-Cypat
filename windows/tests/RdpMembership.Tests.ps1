# Mocked service/RDP checks; no real registry, groups, services or accounts change.
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/Readme.psm1') -Force
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
function Write-Log { param($Level, $Message) $global:messages += $Message }
function Backup-CategoryState { param($Category) 'snapshot' }
function Test-DryRun { $global:dryRun }
function Get-ScenarioReadmeText { param([switch]$NoOpen) '' }
function Confirm-Action { param($Question) $true }
function Get-Service { param($Name) if ($Name -eq 'sshd' -and $global:sshPresent) { [pscustomobject]@{ Name='sshd'; Status='Running'; StartType='Automatic' } } }
function Stop-ServiceBounded { param($Name) $global:stops += $Name; return $false }
function Set-Service { [CmdletBinding()] param($Name, $StartupType) $global:serviceChanges += $Name }
function Get-NetTCPConnection { param($State, $LocalPort) }
function Set-RegistryValue { param($Path, $Name, $Value, $Type, $SnapshotDir) }
function Get-ChildItem { param($Path) }
function Get-LocalGroup { [CmdletBinding()] param($SID) if ($SID -ne 'S-1-5-32-555') { throw 'Wrong group SID' }; if ($global:groupMissing) { throw 'Group unavailable' }; [pscustomobject]@{ Name='Bureau distant' } }
function Get-LocalGroupMember { [CmdletBinding()] param($Group) if ($Group -ne 'Bureau distant') { throw 'Expected localized RDP group' }; if ($global:groupReadFailure) { throw 'Access denied' }; $global:members }
function Get-LocalUser { [CmdletBinding()] param($Name) if ($Name -ne 'alice') { throw 'Unknown local user' }; [pscustomobject]@{ Name='alice'; SID=[pscustomobject]@{ Value='S-1-5-21-1-2-3-1001' } } }
function Get-CimInstance { [CmdletBinding()] param($ClassName, $Filter) if ($ClassName -eq 'Win32_UserAccount' -and -not $global:identityFailure -and $Filter -eq "SID='S-1-5-21-1-2-3-1001'") { [pscustomobject]@{ SID='S-1-5-21-1-2-3-1001' } } }
function Add-LocalGroupMember { [CmdletBinding()] param($Group, $Member) if ($Member -isnot [string] -or $Member -notmatch '^S-1-') { throw 'Expected a SID string accepted by Windows PowerShell 5.1.' }; $global:additions += [pscustomobject]@{ Group=$Group; Sid=$Member } }
$scriptPath=Join-Path $PSScriptRoot '../scripts/services/Services.ps1'
$Scenario=@{ NoUpdates=$true; CriticalServices=@(); RdpRequired=$true; RdpAllowedUsers=@('alice') }
$global:dryRun=$false; $global:messages=@(); $global:members=@([pscustomobject]@{ SID=[pscustomobject]@{Value='S-1-5-21-9-8-7-1001'}; Name='DOMAIN\alice' }); $global:additions=@()
& $scriptPath
Assert-True ($global:additions.Count -eq 1 -and $global:additions[0].Group -eq 'Bureau distant' -and $global:additions[0].Sid -eq 'S-1-5-21-1-2-3-1001') 'Local SID must be added to the localized group despite a domain name collision.'
$global:members += [pscustomobject]@{ SID=[pscustomobject]@{Value='S-1-5-21-1-2-3-1001'}; Name='HOST\alice' }; $global:additions=@()
& $scriptPath
Assert-True ($global:additions.Count -eq 0) 'Existing membership must not be added again.'
foreach ($failure in 'groupMissing', 'groupReadFailure', 'identityFailure', 'preview') {
    $global:groupMissing=$failure -eq 'groupMissing'; $global:groupReadFailure=$failure -eq 'groupReadFailure'; $global:identityFailure=$failure -eq 'identityFailure'; $global:dryRun=$failure -eq 'preview'
    $global:members=@(); $global:additions=@(); $global:messages=@()
    if ($global:dryRun) { & $scriptPath -WhatIf } else { & $scriptPath }
    Assert-True ($global:additions.Count -eq 0) "$failure must not add a group member."
    if (-not $global:dryRun) { Assert-True (@($global:messages | Where-Object { $_ -match 'Could not (verify|add)' }).Count -gt 0) "$failure must be reported." }
}
$global:groupMissing=$false; $global:groupReadFailure=$false; $global:identityFailure=$false; $global:dryRun=$false
$Scenario=@{ NoUpdates=$true; CriticalServices=@(); RdpRequired=$false; RdpAllowedUsers=@() }
$global:sshPresent=$true; $global:stops=@(); $global:serviceChanges=@(); $env:SESSIONNAME='Console'
& $scriptPath
Assert-True ('sshd' -in $global:stops -and $global:serviceChanges.Count -eq 0) 'A failed SSH stop must not disable its startup.'
Write-Host 'RDP identity and session-service safety checks passed.'
