# Identity evidence tests; no services, tasks or accounts are modified.
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/ADAccountSafety.psm1') -Force
function global:Get-CimInstance {
    [CmdletBinding()] param($ClassName, $Filter)
    if ($ClassName -eq 'Win32_UserAccount') { return @() }
    if ($global:serviceFailure) { throw 'Service inventory unavailable.' }
    $global:services
}
function global:Get-ScheduledTask {
    [CmdletBinding()] param()
    if ($global:taskFailure) { throw 'Task inventory unavailable.' }
    $global:tasks
}
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
$resolver = { param($Identity) if ($Identity -eq 'bad@example.invalid') { throw 'unresolved' }; if ($Identity -eq 'worker@example.test') { return 'S-1-5-21-1-2-3-1001' }; return $Identity }
$global:services=@([pscustomobject]@{ StartName='worker@example.test' }); $global:tasks=@([pscustomobject]@{ Principal=[pscustomobject]@{ UserId='S-1-5-21-1-2-3-1002'; GroupId=$null; LogonType='Password' } })
$e=Get-ADLocalIdentityEvidence -Resolve $resolver
Assert-True ($e.Complete -and 'worker' -in $e.Names -and 'example.test' -notin $e.Names -and 'S-1-5-21-1-2-3-1001' -in $e.Sids -and 'S-1-5-21-1-2-3-1002' -in $e.Sids) 'UPN and SID identities must resolve and preserve the username.'
foreach($case in 'service-error','task-error','blank-service','blank-task','group','conflicting-group','unresolved') {
    $global:serviceFailure=$case -eq 'service-error'; $global:taskFailure=$case -eq 'task-error'
    $global:services=@([pscustomobject]@{ StartName=$(if($case -eq 'blank-service'){''}elseif($case -eq 'unresolved'){'bad@example.invalid'}else{'worker@example.test'}) })
    $global:tasks=@([pscustomobject]@{ Principal=[pscustomobject]@{ UserId=$(if($case -eq 'blank-task'){''}else{'S-1-5-21-1-2-3-1002'}); GroupId=$(if($case -eq 'conflicting-group'){'S-1-5-32-545'}else{$null}); LogonType=$(if($case -eq 'group'){'Group'}else{'Password'}) } })
    $e=Get-ADLocalIdentityEvidence -Resolve $resolver
    Assert-True (-not $e.Complete) "$case must prevent automated AD account flag changes."
}
$e=[pscustomobject]@{ Complete=$true; Names=@('worker'); Sids=@('S-1-5-21-1-2-3-1001') }
$basic=@{ Evidence=$e; Name='ordinary'; Sid='S-1-5-21-1-2-3-1100'; ProtectedNames=@('operator'); HasSPN=$false; Description='' }
Assert-True (Test-ADAccountChangeEligible @basic) 'An ordinary verified account should remain eligible for a confirmed fix.'
foreach ($case in 'incomplete','missing-sid','service-name','service-sid','primary','spn','builtin','scorer') {
    $item=$basic.Clone(); $item.Evidence=$e
    switch ($case) {
        'incomplete' { $item.Evidence=[pscustomobject]@{ Complete=$false; Names=@(); Sids=@() } }
        'missing-sid' { $item.Sid='' }
        'service-name' { $item.Name='worker' }
        'service-sid' { $item.Sid='S-1-5-21-1-2-3-1001' }
        'primary' { $item.Name='operator' }
        'spn' { $item.HasSPN=$true }
        'builtin' { $item.Sid='S-1-5-21-1-2-3-500' }
        'scorer' { $item.Description='Aeacus scoring engine' }
    }
    Assert-True (-not (Test-ADAccountChangeEligible @item)) "$case must remain review-only."
}
$global:serviceFailure=$false; $global:taskFailure=$false
$global:services=@([pscustomobject]@{ StartName='S-1-5-32-545' }); $global:tasks=@()
Assert-True (-not (Get-ADLocalIdentityEvidence).Complete) 'A group SID must not be treated as a verified user.'
Remove-Item Function:\global:Get-CimInstance, Function:\global:Get-ScheduledTask
Write-Host 'AD local identity evidence checks passed.'

# Exercise the real account-flag loop with directory objects and confirmations mocked.
$source = Get-Content (Join-Path $PSScriptRoot '../scripts/active-directory/ActiveDirectory.ps1') -Raw
$start = $source.IndexOf('function Test-ADFlagCandidate {')
$end = $source.IndexOf("`n#`n# Account flags", $start)
. ([scriptblock]::Create($source.Substring($start, $end - $start)))
$start = $source.IndexOf('foreach ($check in $flagChecks) {')
$end = $source.IndexOf("`n#`n# Privileged groups", $start)
$loop = [scriptblock]::Create($source.Substring($start, $end - $start))
function Get-Prop($r, $name) { $r.Properties[$name.ToLower()] }
function Get-SidString($r) { $r.Sid }
function Add-Check($area, $object, $current, $recommended, $insecure, $action, $note) { $script:rows += [pscustomobject]@{ Object=$object; Action=$action } }
function Confirm-Action($question) { $script:confirmations++; return $script:approve }
function Invoke-ADFix($question, $action, $arguments) { $script:proposals += $arguments }
$normalUsers = @(
    [pscustomobject]@{ Sid='S-1-5-21-1-2-3-1100'; Properties=@{ samaccountname='ordinary'; distinguishedname='CN=ordinary'; useraccountcontrol=128 } },
    [pscustomobject]@{ Sid='S-1-5-21-1-2-3-1001'; Properties=@{ samaccountname='worker'; distinguishedname='CN=worker'; useraccountcontrol=128 } }
)
$flagChecks = @(@{ Flag=128; Area='Reversible'; Current='on'; Want='off'; Question='Fix' })
$self=@('operator')
foreach ($case in 'confirmed','declined','incomplete') {
    $script:rows=@(); $script:proposals=@(); $script:confirmations=0; $script:approve=$case -ne 'declined'
    $identityEvidence=[pscustomobject]@{ Complete=($case -ne 'incomplete'); Names=@('worker'); Sids=@('S-1-5-21-1-2-3-1001') }
    . $loop
    Assert-True (($script:rows | Where-Object Object -eq 'worker').Action -eq 'Report') "${case}: protected identity must remain report-only."
    if ($case -eq 'confirmed') {
        Assert-True ($script:proposals.Count -eq 1 -and $script:proposals[0].DNs.Count -eq 1 -and $script:proposals[0].DNs[0] -eq 'CN=ordinary') 'Only the ordinary confirmed account may be proposed.'
    } else { Assert-True ($script:proposals.Count -eq 0) "$case must not propose account changes." }
    if ($case -eq 'incomplete') { Assert-True ($script:confirmations -eq 0 -and ($script:rows | Where-Object Action -eq 'Report').Count -eq 2) 'Incomplete discovery must keep all findings report-only.' }
}
Write-Host 'AD account flag workflow checks passed.'
