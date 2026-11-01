# Mock identity discovery without modifying Windows accounts.
# Run with: pwsh -NoProfile -File tests/IdentityDiscovery.Tests.ps1
$ErrorActionPreference = 'Stop'
$source = Get-Content (Join-Path $PSScriptRoot '../scripts/accounts/Accounts.ps1') -Raw
$start = $source.IndexOf('$identitySafetyVerified = $true')
$end = $source.IndexOf('$guest = Get-LocalUser', $start)
if ($start -lt 0 -or $end -lt 0) { throw 'Identity discovery block not found.' }
$discovery = [scriptblock]::Create($source.Substring($start, $end - $start))
function Get-CimInstance { [CmdletBinding()] param($ClassName, $Filter) return $global:services }
function Get-ScheduledTask { [CmdletBinding()] param() return $global:tasks }
function Get-ItemProperty {
    [CmdletBinding()] param($LiteralPath, $Name)
    if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Services\Example' -or $Name -ne 'Type') { throw 'Unexpected template lookup' }
    if ($null -ne $global:templateType) { return [pscustomobject]@{ Type = $global:templateType } }
}
function Write-Log { param($Level, $Message) $global:logs += [pscustomobject]@{ Level = $Level; Message = $Message } }
function Assert-True { param($Condition, $Message) if (-not $Condition) { throw $Message } }
function Invoke-Discovery {
    $global:logs = @()
    . $discovery
    return $identitySafetyVerified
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
Write-Host 'Identity discovery checks passed.'
