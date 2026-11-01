$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../lib/ADAccountSafety.psm1" -Force
function Assert($v,$m) { if (-not $v) { throw $m } }
$r=[pscustomobject]@{Parsed=$true; RosterNeedsReview=$false; Administrators=@('Student'); Users=@('Beans'); AlternateNames=@(); You='Student'}
$e=[pscustomobject]@{Complete=$true; Names=@(); Sids=@()}
$a=[pscustomobject]@{DN='CN=Student'; Name='Student'; DisplayName='Student'; Sid='S-1-5-21-1-2-3-1000'; Uac=512; HasSPN=$false; Description=''; SidHistory=@()}
$u=[pscustomobject]@{DN='CN=Null'; Name='Null'; DisplayName='Null'; Sid='S-1-5-21-1-2-3-1001'; Uac=512; HasSPN=$false; Description=''; SidHistory=@()}
$g=[pscustomobject]@{DN='CN=Admins'; Sid='S-1-5-21-1-2-3-512'; Members=@($a.DN,$u.DN)}
function Plan { @(Get-ADAccountActionPlan -Users @($a,$u) -Groups @($g) -Roster $r -Evidence $e -ProtectedNames @('operator')) }
Assert ((Plan).Count -eq 2) 'Unauthorized member must be disabled and removed.'
foreach($name in 'Student','operator','krbtgt','computer$') {
 $u.Name=$name; Assert ((Plan).Count -eq 0) "Protect $name"
}
$u.Name='Null'; $u.HasSPN=$true; Assert ((Plan).Count -eq 0) 'Protect SPNs'; $u.HasSPN=$false
$u.DisplayName='STUDENT'; Assert ((Plan).Count -eq 0) 'Match display names case insensitively'; $u.DisplayName='Null'
$r.RosterNeedsReview=$true; Assert ((Plan).Count -eq 0) 'Untrusted roster'; $r.RosterNeedsReview=$false
$e.Complete=$false; Assert ((Plan).Count -eq 0) 'Incomplete discovery'; $e.Complete=$true
$a.Uac=514; Assert ((Plan).Count -eq 0) 'Last admin'; $a.Uac=512
$u.Sid='S-1-5-21-1-2-3-500'; Assert ((Plan).Count -eq 1 -and (Plan)[0].Kind -eq 'DisableBuiltin') 'RID500 only explicit disable'
$u.Sid='S-1-5-21-1-2-3-501'; Assert ((Plan).Count -eq 0) 'Protect builtins'
$u.Sid='S-1-5-21-1-2-3-1001'; $u.Uac=514; $g.Members=@($a.DN); Assert ((Plan).Count -eq 0) 'Idempotence'
# Hidden privilege through primaryGroupID (not in the group's member list): plan a primary-group reset.
$h=[pscustomobject]@{DN='CN=Arts'; Name='Arts'; DisplayName='Arts'; Sid='S-1-5-21-1-2-3-1112'; Uac=512; PrimaryGroupId=512; HasSPN=$false; Description=''; SidHistory=@()}
$g.Members=@($a.DN)
$a | Add-Member PrimaryGroupId 513 -Force
$plan=@(Get-ADAccountActionPlan -Users @($a,$h) -Groups @($g) -Roster $r -Evidence $e -ProtectedNames @('operator'))
Assert ($plan.Count -eq 2 -and ($plan | Where-Object { $_.Kind -eq 'ResetPrimaryGroup' -and $_.User.Name -eq 'Arts' }).Count -eq 1) 'Primary-group privilege must be planned for reset.'
$h.PrimaryGroupId=513; Assert (@(Get-ADAccountActionPlan -Users @($a,$h) -Groups @($g) -Roster $r -Evidence $e -ProtectedNames @('operator') | Where-Object { $_.Kind -eq 'ResetPrimaryGroup' }).Count -eq 0) 'Domain Users primary group needs no change.'
$h.PrimaryGroupId=512; $h.Name='Student'; $h.DisplayName='Student'; Assert (@(Get-ADAccountActionPlan -Users @($a,$h) -Groups @($g) -Roster $r -Evidence $e -ProtectedNames @('operator') | Where-Object { $_.Kind -eq 'ResetPrimaryGroup' }).Count -eq 0) 'README admins keep their primary group.'
Write-Host 'AD action planner checks passed.'
$source=Get-Content "$PSScriptRoot/../scripts/active-directory/ActiveDirectory.ps1" -Raw
$start=$source.IndexOf('function Invoke-ADFix {'); $end=$source.IndexOf('function Find-AD', $start)
. ([scriptblock]::Create($source.Substring($start,$end-$start)))
function Test-Unattended { $script:unattended }
function Test-DryRun { $script:preview }
function Confirm-Action { throw 'Gate must precede confirmation' }
$script:writes=0
foreach($mode in 'preview','unattended') {
 $script:preview=$mode -eq 'preview'; $script:unattended=$mode -eq 'unattended'
 Invoke-ADFix 'test' -Action { $script:writes++ }
}
Assert ($script:writes -eq 0) 'Preview/unattended must write nothing'
