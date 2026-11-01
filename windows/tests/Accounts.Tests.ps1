function global:Get-ServiceInventory { [CmdletBinding()] param() Get-CimInstance -ClassName ServiceMock -ErrorAction Stop }
# Mocked account-flow regression tests; no Windows accounts are modified.
# Run with: pwsh -NoProfile -File tests/Accounts.Tests.ps1
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/Readme.psm1') -Force
function global:Write-Log { param($Level, $Message) $global:messages += $Message }
function Backup-CategoryState { param($Category) }
function Get-LocalGroup { [CmdletBinding()] param($SID) if ($SID -eq 'S-1-5-32-545') { if (-not $global:usersGroupMissing) { [pscustomobject]@{ Name = 'Utilisateurs' } }; return }; [pscustomobject]@{ Name = 'Administrators' } }
function global:Get-LocalUser {
	param($Name, $SID)
	if ($SID) { $global:identityQueries++; return $global:users | Where-Object { $_.SID.Value -eq $SID } }
	if ($Name) { return $global:users | Where-Object { $_.Name -eq $Name } }
	return $global:users
}
function Get-LocalGroupMember { [CmdletBinding()] param($Group) if ($Group -eq 'Utilisateurs') { if ($global:groupReadFails) { throw 'Membership read failed' }; return $global:standardMembers }; return $global:members }
function Disable-LocalUser {
	param($Name)
	$global:disabled += $Name
	($global:users | Where-Object Name -eq $Name).Enabled = $false
}
function Remove-LocalGroupMember {
	[CmdletBinding()] param($Group, $Member)
	if ($Member -isnot [string] -or $Member -notmatch '^S-1-') { throw 'Expected a SID string accepted by Windows PowerShell 5.1.' }
	$global:removedMembers += $Member
	$sid = if ($Member -match '^S-1-') { $Member } else { ($global:users | Where-Object Name -eq $Member).SID.Value }
	$target = $global:users | Where-Object { $_.SID.Value -eq $sid } | Select-Object -First 1
	$global:demoted += $target.Name
	$global:members = @($global:members | Where-Object { $_.SID.Value -ne $sid })
}

function global:Get-CimInstance { [CmdletBinding()] param($ClassName, $Filter, $OperationTimeoutSec) if ($ClassName -eq 'Win32_UserAccount') { $global:identityQueries++; foreach ($u in $global:users) { if ($Filter -eq "SID='$($u.SID.Value)'") { [pscustomobject]@{ SID = $u.SID.Value } } }; return }; if ($global:serviceFailure) { [pscustomobject]@{ StartName = 'LocalSystem' }; Write-Error 'Service enumeration failed' }; if ($global:blankService) { [pscustomobject]@{ StartName = '' } }; if ($global:servicePrincipal) { [pscustomobject]@{ StartName = $global:servicePrincipal } } }
function global:Get-ScheduledTask { [CmdletBinding()] param() if ($global:taskFailure) { Write-Error 'Task enumeration failed' }; if ($global:blankTask) { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = ''; GroupId = 'S-1-5-32-545' } } }; if ($global:taskPrincipal) { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $global:taskPrincipal; LogonType = $global:taskLogonType; GroupId = $global:taskGroupId } } } }
function Set-RegistryValue { param($Path, $Name, $Type, $Value) }
function global:Get-ItemProperty { param($Path) [pscustomobject]@{ DefaultUserName = 'autologon' } }
function Get-ScenarioReadmeText { param([switch]$NoOpen) return $global:readme }
function Set-LocalUser { param($Name, $Password, $PasswordNeverExpires) $global:resets += $Name; if ($Password) { $global:passwords += ([System.Net.NetworkCredential]::new('', $Password)).Password } }
function Confirm-Action {
	param($Question)
	if ($Question -match '^Set the new password') { return [bool]$global:approveResets }
	return $Question -match 'BOTH parsed lists|Disable account\(s\)|Remove from Administrators'
}
function New-User($Name, $Sid) {
	[pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = $Sid }; Enabled = $true
		PasswordRequired = $true; PasswordExpires = [datetime]::Now; UserMayChangePassword = $true }
}
function New-Member($Name, $Sid) { [pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = $Sid }; ObjectClass = 'User' } }
Import-Module (Join-Path $PSScriptRoot '../lib/IdentityDiscovery.psm1') -Force
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }

$env:USERNAME = 'operator'
$Scenario = @{ DefaultPassword = 'CyberSecure1!2026' }
$global:readme = "Authorized Administrators:`noperator`n`nAuthorized Users:`nauthorized"
$global:users = @((New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'collision' 'S-1-5-21-1-1001'))
$global:members = @((New-Member 'host\renamed-admin' 'S-1-5-21-1-500'), (New-Member 'domain\collision' 'S-1-5-21-2-1001'))
$global:disabled = @(); $global:demoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ('renamed-admin' -notin $global:disabled) 'A domain member sharing a local username must not count as a local administrator.'

$global:users = @((New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'other-admin' 'S-1-5-21-1-1002'), (New-User 'autologon' 'S-1-5-21-1-1003'))
$global:members = @((New-Member 'host\renamed-admin' 'S-1-5-21-1-500'), (New-Member 'host\other-admin' 'S-1-5-21-1-1002'))
$global:disabled = @(); $global:demoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ('renamed-admin' -in $global:disabled) 'Built-in administrator should use its SID even after renaming.'
Assert-True ('other-admin' -notin $global:disabled -and 'other-admin' -notin $global:demoted) 'Last enabled local administrator must be preserved.'
Assert-True ('autologon' -notin $global:disabled) 'Auto-logon account must be protected.'

$global:servicePrincipal = 'renamed-admin'; $global:taskPrincipal = 'S-1-5-21-1-1002'
$global:users = @((New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'other-admin' 'S-1-5-21-1-1002'), (New-User 'safe-admin' 'S-1-5-21-1-1005'))
$global:members = @((New-Member 'host\renamed-admin' 'S-1-5-21-1-500'), (New-Member 'host\safe-admin' 'S-1-5-21-1-1005'))
$global:disabled = @(); $global:demoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ('renamed-admin' -notin $global:disabled) 'A service identity must protect the renamed built-in administrator.'
Assert-True ('other-admin' -notin $global:disabled) 'A task SID must protect its local account.'
$global:servicePrincipal = $null; $global:taskPrincipal = $null

$global:readme = "Authorized Administrators:`noperator`n`nAuthorized Users:`nfirst`n`nsecond"
$global:users = @((New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'first' 'S-1-5-21-1-1001'), (New-User 'second' 'S-1-5-21-1-1002'))
$global:members = @((New-Member 'host\renamed-admin' 'S-1-5-21-1-500'))
$global:disabled = @(); $global:demoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:disabled.Count -eq 0 -and $global:demoted.Count -eq 0) 'Incomplete roster must not trigger reconciliation.'

$global:readme = $null
$global:users = @((New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'autologon' 'S-1-5-21-1-1003'), (New-User 'target' 'S-1-5-21-1-1004'))
$global:members = @((New-Member 'host\renamed-admin' 'S-1-5-21-1-500'))
$global:approveResets = $true; $global:resets = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True (($global:resets -join ',') -eq 'target') 'Shared password reset must protect built-in and auto-logon accounts.'
$global:resets = @(); $Scenario.DefaultPassword = ''
$failed = $false
try { & (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1') } catch { $failed = $true }
Assert-True ($failed -and $global:resets.Count -eq 0) 'Missing shared password must stop before any password reset.'
$Scenario.DefaultPassword = 'CyberSecure1!2026'; $global:resets = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1') -WhatIf
Assert-True ($global:resets.Count -eq 0) 'WhatIf must not reset passwords.'
Write-Host 'Mocked account safety checks passed.'

# All dangerous paths must fail closed, including the earlier built-in disables.
$Scenario.DefaultPassword = 'CyberSecure1!2026'
$global:readme = "Authorized Administrators:`noperator`n`nAuthorized Users:`nauthorized"
$global:approveResets = $true
foreach ($failure in 'services', 'tasks', 'unresolved', 'upn', 'group', 'blank-service') {
	$global:serviceFailure = $failure -eq 'services'
	$global:taskFailure = $failure -eq 'tasks'
	$global:blankTask = $failure -eq 'group'
	$global:blankService = $failure -eq 'blank-service'
	$global:servicePrincipal = if ($failure -eq 'unresolved') { 'missing-user' } elseif ($failure -eq 'upn') { 'worker@unresolvable.invalid' } else { $null }
	$global:users = @((New-User 'operator' 'S-1-5-21-1-1100'), (New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'guest' 'S-1-5-21-1-501'), (New-User 'worker' 'S-1-5-21-1-1101'))
	$global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'), (New-Member 'host\worker' 'S-1-5-21-1-1101'))
	$global:disabled = @(); $global:demoted = @(); $global:resets = @()
	. (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
	Assert-True ($global:disabled.Count -eq 0 -and $global:demoted.Count -eq 0 -and $global:resets.Count -eq 0) "$failure must block every disable, demotion and reset. disabled=$($global:disabled -join ','); demoted=$($global:demoted -join ','); resets=$($global:resets -join ',')"
	if ($failure -eq 'upn') { Assert-True ('worker' -in $serviceAccountNames -and 'unresolvable.invalid' -notin $serviceAccountNames) 'UPN fallback must protect the username, not its domain.' }
}
$global:serviceFailure = $false; $global:taskFailure = $false; $global:blankTask = $false; $global:blankService = $false
$env:COMPUTERNAME = 'host'
foreach ($principal in 'worker', '.\worker', 'host\worker', 'S-1-5-21-1-1101') {
	$global:servicePrincipal = $principal
	$global:disabled = @(); $global:demoted = @(); $global:resets = @()
	& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
	Assert-True ('worker' -notin $global:disabled -and 'worker' -notin $global:demoted -and 'worker' -notin $global:resets) "Service principal $principal must protect its account."
	Assert-True ('guest' -in $global:disabled) 'Verified discovery must allow an otherwise safe Guest disable.'
	($global:users | Where-Object Name -eq 'guest').Enabled = $true
}
$global:servicePrincipal = $null; $global:readme = $null
$global:users += New-User 'second-target' 'S-1-5-21-1-1102'
$global:resets = @(); $global:passwords = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:passwords.Count -eq 2 -and @($global:passwords | Select-Object -Unique).Count -eq 1 -and $global:passwords[0] -eq $Scenario.DefaultPassword) 'All reset accounts must receive the same configured password.'
Write-Host 'Fail-closed account identity checks passed.'

$global:servicePrincipal = 'S-1-5-21-1-501'; $global:disabled = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ('guest' -notin $global:disabled) 'Guest must be protected when a service uses its SID.'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1'), [ref]$tokens, [ref]$parseErrors)
$deleteCommands = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Remove-LocalUser' }, $true)
Assert-True ($parseErrors.Count -eq 0 -and $deleteCommands.Count -eq 0) 'Account management must disable accounts, never delete them.'

function Confirm-Action { param($Question) $Question -like 'Rename the built-in*' }
function Read-Host { param($Prompt) 'new-name' }
function Rename-LocalUser { param($Name, $NewName, $ErrorAction) $global:renamed += $Name }
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100'), (New-User 'renamed-admin' 'S-1-5-21-1-500'), (New-User 'autologon' 'S-1-5-21-1-501'))
$global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'))
$global:servicePrincipal = 'S-1-5-21-1-500'; $global:renamed = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:renamed.Count -eq 0) 'Approved rename must still protect service and autologon identities.'
$global:servicePrincipal = $null; $global:taskFailure = $true; $global:renamed = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:renamed.Count -eq 0) 'Failed discovery must block approved renames.'
$global:taskFailure = $false; $global:renamed = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True (($global:renamed -join ',') -eq 'renamed-admin') 'Verified non-protected built-in rename should remain available.'
Write-Host 'Account rename protection checks passed.'

# Report simultaneous service and task gaps while keeping account changes blocked.
$global:blankService = $true; $global:blankTask = $true; $global:servicePrincipal = $null
$global:messages = @(); $global:disabled = @(); $global:demoted = @(); $global:resets = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True (@($global:messages | Where-Object { $_ -like 'Service identities unavailable: 1*' }).Count -eq 1) 'Missing service count must be reported.'
Assert-True (@($global:messages | Where-Object { $_ -like 'Tasks with unverified individual identities: 1*' }).Count -eq 1) 'Missing task count must be reported.'
Assert-True ($global:disabled.Count -eq 0 -and $global:demoted.Count -eq 0 -and $global:resets.Count -eq 0) 'Incomplete identities must continue to block account changes.'
Write-Host 'Combined identity discovery reporting checks passed.'

foreach ($groupCase in @(@{ Logon = 'Group'; Group = $null }, @{ Logon = 4; Group = $null }, @{ Logon = 'Interactive'; Group = 'S-1-5-32-545' })) {
	$global:blankService = $false; $global:blankTask = $false; $global:taskPrincipal = 'S-1-5-32-545'; $global:taskLogonType = $groupCase.Logon; $global:taskGroupId = $groupCase.Group
	$global:disabled = @(); $global:demoted = @(); $global:resets = @(); $global:renamed = @()
	& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
	Assert-True ($global:disabled.Count -eq 0 -and $global:demoted.Count -eq 0 -and $global:resets.Count -eq 0 -and $global:renamed.Count -eq 0) 'Group or conflicting task fields must block account mutations.'
}
Write-Host 'Group task identity checks passed.'

foreach ($principal in 'S-1-5-32-545', 'S-1-5-21-1-9999') {
	$global:taskPrincipal = $principal; $global:taskLogonType = 'Interactive'; $global:taskGroupId = $null; $global:disabled = @(); $global:demoted = @(); $global:resets = @(); $global:renamed = @()
	& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
	Assert-True ($global:disabled.Count -eq 0 -and $global:demoted.Count -eq 0 -and $global:resets.Count -eq 0 -and $global:renamed.Count -eq 0) 'Group and orphan SIDs must block account changes.'
}
Write-Host 'SID account type checks passed.'

# A shared identity is resolved once; repeated lookup failures still fail closed.
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100'), (New-User 'worker' 'S-1-5-21-1-1101'))
$global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'))
$global:taskLogonType = 'Interactive'; $global:taskGroupId = $null; $global:taskPrincipal = 'S-1-5-21-1-1101'; $global:servicePrincipal = $global:taskPrincipal; $global:identityQueries = 0
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:identityQueries -eq 1) 'Shared service/task user must be resolved once per category.'
$global:taskPrincipal = 'S-1-5-21-1-9999'; $global:servicePrincipal = $global:taskPrincipal; $global:identityQueries = 0; $global:disabled = @(); $global:demoted = @(); $global:resets = @(); $global:renamed = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:identityQueries -eq 1 -and $global:disabled.Count -eq 0 -and $global:demoted.Count -eq 0 -and $global:resets.Count -eq 0 -and $global:renamed.Count -eq 0) 'Cached unresolved SID must remain fail-closed.'
Write-Host 'Repeated identity lookup checks passed.'

# Incomplete identity discovery must not make protected administrators look
# missing or permit promotion of accounts whose service use is unknown.
function Confirm-Action { param($Question) $global:questions += $Question; return $Question -match 'BOTH parsed lists|Add to Administrators' }
function Add-LocalGroupMember { [CmdletBinding()] param($Group, $Member) if ($Member -isnot [string] -or $Member -notmatch '^S-1-') { throw 'Expected a SID string accepted by Windows PowerShell 5.1.' }; if ($global:groupAddFails) { throw 'Membership write failed' }; $global:groupAdds += [pscustomobject]@{ Group = $Group; Sid = $Member }; $account = $global:users | Where-Object { $_.SID.Value -eq $Member } | Select-Object -First 1; $global:promoted += $account.Name }
$global:readme = "Authorized Administrators:`noperator`nworker`n`nAuthorized Users:`nworker"
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100'), (New-User 'worker' 'S-1-5-21-1-1101'))
$global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'))
$global:serviceFailure = $true; $global:servicePrincipal = $null; $global:taskPrincipal = $null; $global:questions = @(); $global:promoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:promoted.Count -eq 0 -and @($global:questions | Where-Object { $_ -match 'Add to Administrators' }).Count -eq 0) 'Incomplete discovery must block administrator promotions.'
$global:serviceFailure = $false; $global:questions = @(); $global:promoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True (($global:promoted -join ',') -eq 'worker') 'Verified discovery should allow confirmed promotion of a non-protected user.'
$global:servicePrincipal = 'worker'; $global:questions = @(); $global:promoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:promoted.Count -eq 0) 'Service identities must not be promoted by roster reconciliation.'
$global:servicePrincipal = $null; $global:members += New-Member 'host\worker' 'S-1-5-21-1-1101'; $global:questions = @(); $global:promoted = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True ($global:promoted.Count -eq 0 -and @($global:questions | Where-Object { $_ -match 'Add to Administrators' }).Count -eq 0) 'Existing administrators must not be offered for re-addition.'
Write-Host 'Administrator promotion safety checks passed.'

# SID-based group operations avoid localization and domain/local name collisions.
function Confirm-Action { param($Question) return $Question -match 'BOTH parsed lists|Create account|Remove from Administrators' }
function New-LocalUser {
    [CmdletBinding()] param($Name, $Password, [switch]$PasswordNeverExpires)
    $account = New-User $Name 'S-1-5-21-1-1200'
    $global:users += $account; $global:created += $Name
    return $account
}
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100'))
$global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'))
$global:standardMembers = @(); $global:created = @(); $global:groupAdds = @(); $global:promoted = @()
$global:readme = "Authorized Administrators:`noperator`n`nAuthorized Users:`nnewuser"
$global:servicePrincipal = $null; $global:taskPrincipal = $null; $global:usersGroupMissing = $false
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True (($global:created -join ',') -eq 'newuser') 'Confirmed missing user must be created.'
Assert-True ($global:groupAdds.Count -eq 1 -and $global:groupAdds[0].Group -eq 'Utilisateurs' -and $global:groupAdds[0].Sid -eq 'S-1-5-21-1-1200') 'Creation must use localized built-in group and the new local SID.'
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100')); $global:created = @(); $global:usersGroupMissing = $true
$creationFailed = $false
try { & (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1') } catch { $creationFailed = $true }
Assert-True ($creationFailed -and $global:created.Count -eq 0) 'Missing built-in Users group must block creation before mutation.'
$global:usersGroupMissing = $false; $global:groupReadFails = $true; $global:created = @()
$creationFailed = $false
try { & (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1') } catch { $creationFailed = $true }
Assert-True ($creationFailed -and $global:created.Count -eq 0) 'Unreadable Users membership must block creation before mutation.'
$global:groupReadFails = $false
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100'), (New-User 'worker' 'S-1-5-21-1-1101'))
$global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'), (New-Member 'host\worker' 'S-1-5-21-1-1101'), (New-Member 'domain\worker' 'S-1-5-21-2-1101'))
$global:readme = "Authorized Administrators:`noperator`n`nAuthorized Users:`nworker"; $global:demoted = @(); $global:removedMembers = @()
& (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1')
Assert-True (($global:demoted -join ',') -eq 'worker') 'Confirmed extra local administrator must be demoted.'
Assert-True ($global:removedMembers.Count -eq 1 -and $global:removedMembers[0] -eq 'S-1-5-21-1-1101') 'Demotion must pass the local SID rather than an ambiguous name.'
Assert-True (@($global:members | Where-Object { $_.SID.Value -eq 'S-1-5-21-2-1101' }).Count -eq 1) 'A same-named domain administrator must remain untouched.'
Write-Host 'Localized and collision-safe account membership checks passed.'

# A post-creation membership failure is explicit and preserves the account.
$global:users = @((New-User 'operator' 'S-1-5-21-1-1100')); $global:members = @((New-Member 'host\operator' 'S-1-5-21-1-1100'))
$global:readme = "Authorized Administrators:`noperator`n`nAuthorized Users:`nnewuser"; $global:created = @(); $global:messages = @(); $global:groupAddFails = $true
$creationFailed = $false
try { & (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1') } catch { $creationFailed = $true }
Assert-True ($creationFailed -and ($global:created -join ',') -eq 'newuser' -and @($global:users | Where-Object Name -eq 'newuser').Count -eq 1) 'Failed membership must retain the created user for review.'
Assert-True (@($global:messages | Where-Object { $_ -match 'retained for manual review' }).Count -eq 1) 'Partial creation must be reported.'
$global:groupAddFails = $false
Write-Host 'Partial account creation checks passed.'
