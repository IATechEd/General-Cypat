function global:Get-LocalUser {
    [CmdletBinding()] param($SID)
    if ($SID) {
        if ($global:orphanSid) { return }
        [pscustomobject]@{ SID = [pscustomobject]@{ Value = "$SID" } }
    } else { [pscustomobject]@{ SID = [pscustomobject]@{ Value = 'S-1-5-21-1-1000' } } }
}
function global:Get-ServiceInventory { [CmdletBinding()] param() $global:services }
# Mock identity discovery without modifying Windows accounts.
# Run with: pwsh -NoProfile -File tests/IdentityDiscovery.Tests.ps1
$ErrorActionPreference = 'Stop'
function global:Get-CimInstance {
    [CmdletBinding()] param($ClassName, $Filter, $OperationTimeoutSec)
    # A user lookup resolves every SID to exactly one user account (unless the test says it is an orphan).
    if ($ClassName -eq 'Win32_UserAccount') { if ($global:orphanSid) { return @() }; return @([pscustomobject]@{ SID = ($Filter -replace "SID='|'", '') }) }
    return $global:services
}
function global:Get-ScheduledTask { [CmdletBinding()] param() return $global:tasks }
function global:Get-ItemProperty {
    [CmdletBinding()] param($LiteralPath, $Name)
    if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Services\Example' -or $Name -ne 'Type') { throw 'Unexpected template lookup' }
    if ($null -ne $global:templateType) { return [pscustomobject]@{ Type = $global:templateType } }
}
function global:Write-Log { param($Level, $Message) $global:logs += [pscustomobject]@{ Level = $Level; Message = $Message } }
Import-Module (Join-Path $PSScriptRoot '../lib/IdentityDiscovery.psm1') -Force
function Assert-True { param($Condition, $Message) if (-not $Condition) { throw $Message } }
function Invoke-Discovery {
    $global:logs = @()
    $evidence = Get-ServiceTaskIdentityEvidence
    return $evidence.Verified
}
function New-Service { param($Name) [pscustomobject]@{ Name = $Name; StartName = '' } }
function New-Task { param($UserId, $GroupId, $LogonType) [pscustomobject]@{ TaskPath = '\'; TaskName = 'Test'; Principal = [pscustomobject]@{ UserId = $UserId; GroupId = $GroupId; LogonType = $LogonType } } }
$global:tasks = @(); $global:services = @((New-Service 'Example_ab12')); $global:templateType = 0x60
Assert-True (Invoke-Discovery) 'A flagged per-user template should be accepted.'
Assert-True (@($global:logs | Where-Object { $_.Level -eq 'Info' -and $_.Message -match '1 per-user service instance\(s\) and 0 built-in-group task\(s\)' }).Count -eq 1) 'Service count must be logged.'
$global:services = @((New-Service 'Example'))
Assert-True (-not (Invoke-Discovery)) 'A service without a suffix must block.'
$global:services = @((New-Service 'Example_ab12'))
foreach ($type in @(0x10, $null)) {
    $global:templateType = $type
    Assert-True (-not (Invoke-Discovery)) 'An unflagged or missing template must block.'
}
$global:services = @()
$groups = @('Administrators', 'Users', 'Authenticated Users', 'Everyone', 'INTERACTIVE', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-4')
foreach ($group in $groups) {
    foreach ($logon in @('Group', '4')) {
        $global:tasks = @((New-Task '' $group $logon))
        Assert-True (Invoke-Discovery) "Built-in group $group with logon $logon should be accepted."
        Assert-True (@($global:logs | Where-Object { $_.Level -eq 'Info' -and $_.Message -match '0 per-user service instance\(s\) and 1 built-in-group task\(s\)' }).Count -eq 1) 'Task count must be logged.'
    }
}
foreach ($task in @((New-Task '' 'Custom' 'Group'), (New-Task '' '' 'Group'), (New-Task 'person' 'Users' 'Group'), [pscustomobject]@{ Principal = $null; TaskPath = '\'; TaskName = 'Blank' })) {
    $global:tasks = @($task)
    Assert-True (-not (Invoke-Discovery)) 'Unverified task principal must block.'
}
$global:templateType = 0x40; $global:services = @((New-Service 'Example_ab12'), (New-Service 'Unknown'))
$global:tasks = @((New-Task '' 'Users' 'Group'))
Assert-True (-not (Invoke-Discovery)) 'One unresolved item must block a mixed inventory.'
Assert-True (@($global:logs | Where-Object { $_.Level -eq 'Info' -and $_.Message -match '1 per-user service instance\(s\) and 1 built-in-group task\(s\)' }).Count -eq 1) 'Mixed inventory counts must be logged.'
# Virtual service identities are service SIDs, never local users: non-blocking, no user lookup.
$global:tasks = @()
foreach ($virtual in @('NT SERVICE\McmSvc', 'IIS APPPOOL\DefaultAppPool', 'Window Manager\DWM-1', 'Font Driver Host\UMFD-0', 'NT VIRTUAL MACHINE\Virtual Machines')) {
    $global:services = @([pscustomobject]@{ Name = 'Virt'; StartName = $virtual })
    Assert-True (Invoke-Discovery) "Virtual service identity '$virtual' should be accepted."
}
# Interactive-logon tasks (Windows creates one per user for OneDrive/SoftLanding) run only while
# that user is signed in and store no credentials: they must neither block nor bind the user.
$global:services = @()
$global:tasks = @((New-Task 'S-1-5-21-1-1001' '' 'Interactive'), (New-Task 'S-1-5-21-1-1002' '' '3'))
$global:logs = @(); $evidence = Get-ServiceTaskIdentityEvidence
Assert-True $evidence.Verified 'Interactive-logon tasks must not block identity safety.'
Assert-True (@($evidence.ServiceAccountNames).Count -eq 0 -and @($evidence.ServiceAccountSids).Count -eq 0) 'Interactive-logon task users must not be treated as service accounts.'
Assert-True (@($global:logs | Where-Object { $_.Level -eq 'Info' -and $_.Message -match '2 interactive-logon task\(s\) ignored' }).Count -eq 1) 'Interactive task count must be logged.'
# Password-storing logon types still bind to the account (and fail closed when it cannot be resolved).
foreach ($logon in 'Password', 'S4U', 'InteractiveOrPassword', 'ServiceAccount') {
    $global:tasks = @((New-Task 'S-1-5-21-1-1003' '' $logon))
    $evidence = Get-ServiceTaskIdentityEvidence
    Assert-True ($evidence.Verified -and @($evidence.ServiceAccountSids) -contains 'S-1-5-21-1-1003') "Logon type $logon must still bind to the account."
}
# An Interactive-logon principal that is an orphan SID stays unverified (fail closed) and is never recorded.
$global:orphanSid = $true; $global:tasks = @((New-Task 'S-1-5-21-1-1999' '' 'Interactive'))
$evidence = Get-ServiceTaskIdentityEvidence
Assert-True (-not $evidence.Verified) 'An orphan Interactive-task SID must fail closed.'
$global:orphanSid = $false
Write-Host 'Identity discovery checks passed.'
