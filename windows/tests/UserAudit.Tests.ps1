# Mocked UserAudit checks; no accounts or group memberships are changed.
$ErrorActionPreference = 'Stop'
function Write-Log { param($Level, $Message) $global:messages += $Message }
function Write-Host { param($Object, $ForegroundColor) }
function Get-LocalUser { $global:users }
function Get-LocalGroup { [CmdletBinding()] param($SID) if ($SID -ne 'S-1-5-32-544') { throw 'Wrong group SID' }; [pscustomobject]@{ Name='Administrateurs' } }
function Get-LocalGroupMember { [CmdletBinding()] param($Group) if ($Group -ne 'Administrateurs') { throw 'Localized group was not used.' }; if ($global:membershipError) { throw 'Membership unavailable' }; $global:members }
function Test-DryRun { return $global:dryRun }
function Test-Unattended { return $global:unattended }
function Get-ScenarioReadmeText { param([switch]$NoOpen) $global:readmeNoOpen = $NoOpen.IsPresent; 'scenario' }
function Get-ReadmeAccountInstruction { param($Text) @() }
function ConvertFrom-ReadmeText { param($Text) [pscustomobject]@{ Parsed=$true; RosterNeedsReview=$false; Administrators=@('bob'); Users=@('alice'); You=$null } }
function User($Name, $Sid) { [pscustomobject]@{ Name=$Name; SID=[pscustomobject]@{ Value=$Sid }; Enabled=$true; PasswordRequired=$true; PasswordExpires=$null } }
function Member($Name, $Sid) { [pscustomobject]@{ Name=$Name; SID=[pscustomobject]@{ Value=$Sid }; ObjectClass='User' } }
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
$global:users=@((User 'alice' 'S-1-5-21-1-2-3-1001'), (User 'bob' 'S-1-5-21-1-2-3-1002'), (User 'renamed-built-in' 'S-1-5-21-1-2-3-500'))
$global:members=@((Member 'DOMAIN\alice' 'S-1-5-21-9-8-7-1001'), (Member 'HOST\bob' 'S-1-5-21-1-2-3-1002'))
$global:messages=@(); $global:membershipError=$false
$output=@(& (Join-Path $PSScriptRoot '../scripts/accounts/UserAudit.ps1'))
Assert-True (($output -join "`n") -match 'alice\s+Enabled=True\s+Admin=False') 'Domain name collision must not make a local account an administrator.'
Assert-True (($output -join "`n") -match 'bob\s+Enabled=True\s+Admin=True') 'Local administrator must be matched by SID.'
Assert-True (($output -join "`n") -match 'renamed-built-in.*built-in') 'Renamed built-in account must be detected by RID.'
Assert-True (@($global:messages | Where-Object { $_ -match "'alice' is an Administrator|'bob' is an authorized administrator but isn't|renamed-built-in.*NOT in" }).Count -eq 0) 'Audit must not report false privilege or unauthorized built-in findings.'
$global:members += Member 'HOST\alice' 'S-1-5-21-1-2-3-1001'; $global:messages=@()
& (Join-Path $PSScriptRoot '../scripts/accounts/UserAudit.ps1') | Out-Null
Assert-True (@($global:messages | Where-Object { $_ -match "'alice' is an Administrator" }).Count -eq 1) 'Real local administrator mismatch must be reported.'
$global:membershipError=$true; $global:messages=@()
$output=@(& (Join-Path $PSScriptRoot '../scripts/accounts/UserAudit.ps1'))
Assert-True (($output -join "`n") -match 'bob\s+Enabled=True\s+Admin=unknown') 'Unreadable group membership must be shown as unknown.'
Assert-True (@($global:messages | Where-Object { $_ -match "Administrator membership could not be verified" }).Count -eq 1) 'Incomplete membership discovery must be reported.'
Assert-True (@($global:messages | Where-Object { $_ -match "'bob' is an authorized administrator but isn't" }).Count -eq 0) 'Unreadable membership must not generate a false demotion finding.'
Write-Output 'User audit SID and unknown-state checks passed.'

foreach ($mode in 'interactive', 'dry-run', 'unattended', 'whatif') {
    $global:membershipError=$false; $global:dryRun=$mode -eq 'dry-run'; $global:unattended=$mode -eq 'unattended'; $global:readmeNoOpen=$null
    if ($mode -eq 'whatif') { & (Join-Path $PSScriptRoot '../scripts/accounts/UserAudit.ps1') -WhatIf | Out-Null }
    else { & (Join-Path $PSScriptRoot '../scripts/accounts/UserAudit.ps1') | Out-Null }
    Assert-True ($global:readmeNoOpen -eq ($mode -ne 'interactive')) "$mode must choose the appropriate README opening behavior."
}
Write-Output 'README opening mode checks passed.'
