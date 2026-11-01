# Identity evidence tests; no services, tasks or accounts are modified.
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/ADAccountSafety.psm1') -Force
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
function global:Get-ServiceTaskIdentityEvidence { [pscustomobject]@{ Verified=$true; ServiceAccountNames=@('worker'); ServiceAccountSids=@('S-1-5-21-1-2-3-1001') } }
$adapted=Get-ADLocalIdentityEvidence
Assert-True ($adapted.Complete -and 'worker' -in $adapted.Names) 'Shared evidence must be adapted.'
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
