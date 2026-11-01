$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../lib/Common.psm1'),[ref]$tokens,[ref]$errors)
if ($errors) { throw $errors }
foreach ($name in 'Remove-ServiceObjectDangerousRights','Repair-ServiceObjectDangerousRights','ConvertFrom-ServiceObjectSddl','Confirm-Action','Test-Unattended') {
    $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Assert($value,$message) { if (-not $value) { throw $message } }
$original='D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPDTLOCRRCWDWO;;;WD)S:(AU;FA;CCDCLCSWRPWPDTLOSDRCWDWO;;;WD)'
# Linux cannot construct RawSecurityDescriptor. This test-only parser double
# exposes numeric masks/SIDs and preserves untouched text; Windows uses .NET.
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    function ConvertFrom-ServiceObjectSddl {
        param($Sddl)
        $map=@{CC=1;DC=2;LC=4;SW=8;RP=16;WP=32;DT=64;LO=128;CR=256;SD=65536;RC=131072;WD=262144;WO=524288;GA=268435456;GW=1073741824}
        $sid=@{SY='S-1-5-18';BA='S-1-5-32-544';AU='S-1-5-11';WD='S-1-1-0';BU='S-1-5-32-545';IU='S-1-5-4';AN='S-1-5-7'}
        $acl=New-Object Collections.ArrayList
        foreach ($m in [regex]::Matches(($Sddl -split 'S:',2)[0],'\((A|D);([^;]*);([^;]*);;;([^)]*)\)')) {
            $mask=0
            foreach ($r in [regex]::Matches($m.Groups[3].Value,'..')) { $mask=$mask -bor $map[$r.Value] }
            [void]$acl.Add([pscustomobject]@{AceQualifier=$(if($m.Groups[1].Value -eq 'A'){[Security.AccessControl.AceQualifier]::AccessAllowed}else{[Security.AccessControl.AceQualifier]::AccessDenied});SecurityIdentifier=[pscustomobject]@{Value=$sid[$m.Groups[4].Value]};AccessMask=$mask;Text=$m.Value;OriginalMask=$mask;Codes=$m.Groups[3].Value})
        }
        Add-Member -InputObject $acl -MemberType ScriptMethod -Name RemoveAce -Value {param($i) $this.RemoveAt($i)}
        $d=[pscustomobject]@{DiscretionaryAcl=$acl;Original=$Sddl;Map=$map}
        $d | Add-Member ScriptMethod GetSddlForm {
            param($sections)
            $parts=@()
            foreach($a in $this.DiscretionaryAcl) {
                $codes=''
                foreach($r in [regex]::Matches($a.Codes,'..')) { if($a.AccessMask -band $this.Map[$r.Value]){$codes+=$r.Value} }
                $parts+=$a.Text.Replace(';;'+$a.Codes+';',';;'+$codes+';')
            }
            $suffix=($this.Original -split 'S:',2)
            $out='D:'+($parts -join '')
            if($suffix.Count -gt 1){$out+='S:'+$suffix[1]}
            $out
        }
        return $d
    }
}
$result=Remove-ServiceObjectDangerousRights $original
$expected=$original.Replace('CCLCSWRPWPDTLOCRRCWDWO;;;WD','CCLCSWRPDTLOCRRC;;;WD')
Assert ($result.Sddl -ceq $expected) 'EventLog safe rights / other ACEs / SACL preserved'
Assert (($result.RemovedRights[0].Rights -join ',') -eq 'WD,WO,WP') 'Removed rights report'
foreach($s in @('D:(A;;CCLCRPLORC;;;WD)','D:(A;;GA;;;BA)')) {
    Assert ((Remove-ServiceObjectDangerousRights $s).Sddl -ceq $s) 'Safe/protected unchanged'
}
Assert ((Remove-ServiceObjectDangerousRights 'D:(A;;GAGWWDWODCSDWP;;;WD)').Sddl -eq 'D:') 'Empty ACE removed'
function Get-Service { [CmdletBinding()]param() [pscustomobject]@{Name=$script:serviceName;DisplayName=$script:displayName} }
function Get-ServiceObjectSddl {param($Name) $script:current}
function Set-ServiceObjectSddl {
    param($Name,$Sddl)
    $script:writes+=,$Sddl
    if ($script:fail -and $Sddl -ne $original) {throw 'write failed'}
    $script:current=$Sddl
}
function Save-ServiceObjectAclSnapshot {param($Name,$Sddl,[switch]$RequirePersisted) $script:saved=$Sddl}
function Test-DryRun {$script:dry}
function Read-Host {param($Prompt) $script:prompts++; if($script:decline){'n'}else{'y'}}
function Write-Log {param($Level,$Message)}
foreach($mode in 'success','dry','whatif','unattended','decline','failure','scorer','display-scorer','safe','admins','peruser') {
    $script:current=$original; $script:writes=@(); $script:saved=$null; $script:prompts=0
    $script:serviceName='EventLog'; $script:displayName='Windows Event Log'
    $script:dry=$mode -eq 'dry'; $script:Unattended=$mode -eq 'unattended'
    $script:decline=$mode -eq 'decline'; $script:fail=$mode -eq 'failure'
    if($mode -eq 'scorer'){$script:serviceName='CSSClient'}
    if($mode -eq 'peruser'){$script:serviceName='ConsentUxUserSvc_a1c3b'}   # per-user instances are regenerated each session
    if($mode -eq 'display-scorer'){$script:displayName='Aeacus agent'}
    if($mode -eq 'safe'){$script:current=$expected}
    if($mode -eq 'admins'){$script:current='D:(A;;GA;;;BA)'}
    Repair-ServiceObjectDangerousRights -WhatIf:($mode -eq 'whatif')
    if($mode -eq 'success'){
        Assert ($script:writes.Count -eq 1) 'One write'
        Assert ($script:saved -ceq $original) 'Original snapshot'
        Assert ($script:current -ceq $expected) 'Sanitized'
        Repair-ServiceObjectDangerousRights
        Assert ($script:writes.Count -eq 1) 'Idempotent'
        Assert ($script:prompts -eq 1) 'One prompt'
    } elseif($mode -eq 'failure'){
        Assert ($script:writes.Count -eq 2) 'Rollback attempted'
        Assert ($script:writes[1] -ceq $original) 'Original restored'
    } else {Assert ($script:writes.Count -eq 0) "No mutation: $mode"}
}
Write-Host 'Service object hardening checks passed (Linux descriptor double; native parsing requires Windows).'
