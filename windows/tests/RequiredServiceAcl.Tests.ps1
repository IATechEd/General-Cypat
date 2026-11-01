# Mock-only checks, compatible with Windows PowerShell 5.1 and Linux pwsh.
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../lib/Common.psm1'),[ref]$tokens,[ref]$errors)
if ($errors) { throw $errors }
foreach ($name in 'Enable-RequiredService','Repair-RequiredServiceAcl','Test-ServiceAccessDenied','Repair-RequiredServiceObjectAcl','ConvertFrom-ServiceObjectSddl') {
    $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
$script:originalSddl='D:(A;;CCLCLORC;;;AU)(A;;CCDCLCSWRPLORCWDWO;;;SY)(A;;CCLCSWRPLORCWDWO;;;BA)(A;;CCLCLO;;;BU)S:(AU;FA;CCDCLCSWRPWPDTLOSDRCWDWO;;;WD)'
$script:fullSddl=$script:originalSddl.Replace('CCLCSWRPLORCWDWO;;;BA','CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA')
$script:objectSddl=$script:fullSddl
# RawSecurityDescriptor is Windows-only. Exercise control flow on Linux with
# a narrow descriptor double; Windows runs exercise the real .NET parser.
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    function ConvertFrom-ServiceObjectSddl {
        param($Sddl)
        if ($Sddl -notmatch '^D:') { throw 'Unreadable descriptor' }
        $mask=if ($Sddl -eq $script:fullSddl) {0xF01FF} else {0xE019D}
        $obj=[pscustomobject]@{
            Original=$Sddl
            DiscretionaryAcl=@([pscustomobject]@{
                AceQualifier=[Security.AccessControl.AceQualifier]::AccessAllowed
                SecurityIdentifier=[pscustomobject]@{Value='S-1-5-32-544'}
                AccessMask=$mask
            })
        }
        $obj | Add-Member ScriptMethod GetSddlForm {
            param($sections)
            if ($this.DiscretionaryAcl[0].AccessMask -eq 0xF01FF) {
                return $this.Original.Replace('CCLCSWRPLORCWDWO;;;BA','CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA')
            }
            return $this.Original
        }
        return $obj
    }
}
function Get-ServiceObjectSddl { param($Name) $script:reads++; return $script:objectSddl }
function Set-ServiceObjectSddl {
    param($Name,$Sddl)
    $script:writes+=,$Sddl
    if ($script:sdFail -and $Sddl -ne $script:originalSddl) { throw 'sdset failed' }
    $script:aceDone=$true
}
function Save-ServiceObjectAclSnapshot { param($Name,$Sddl) $script:saved=$Sddl }
$script:reads=0; $script:writes=@(); $script:sdFail=$false
function Assert($value,$message) { if (-not $value) { throw $message } }
function Test-DryRun { $script:dry }
function Confirm-Action { param($Question) $script:approve }
function Write-Log { param($Level,$Message) }
function Get-Service { [CmdletBinding()]param($Name) [pscustomobject]@{StartType=$script:startType;Status='Stopped'} }
function Set-Service { [CmdletBinding()]param($Name,$StartupType) if ($script:aceDone) { $script:events+="svc:$StartupType"; return }; if ($script:denied) { throw [UnauthorizedAccessException]::new() }; throw 'Different failure' }
function Get-ItemProperty { [CmdletBinding()]param($LiteralPath,$Name) [pscustomobject]@{Start=4} }
function Get-Acl { [CmdletBinding()]param($Path) [pscustomobject]@{Sddl='original'} }
function Save-ServiceAclSnapshot { param($Name,$Acl) $script:events+='backup' }
function Initialize-ServiceAclPrivilege { }
function New-Object {
    param($TypeName,$ArgumentList)
    $obj=[pscustomobject]@{Sddl='modified'}
    $obj | Add-Member ScriptMethod SetOwner {param($o)}
    $obj | Add-Member ScriptMethod SetSecurityDescriptorSddlForm {param($s) $this.Sddl=$s}
    $obj | Add-Member ScriptMethod AddAccessRule {param($r) $this.Sddl='modified'}
    $obj | Add-Member ScriptMethod Dispose {}
    $obj
}
function Set-ServiceKeySecurity { param($Name,$Security,$Rights)
    if ($Security.Sddl -eq 'original') { $script:events+='restore' }
    elseif ($Rights -eq 'TakeOwnership') { $script:events+='ownership' }
    else { $script:events+='ace'; $script:aceDone=$true }
}
function Start-RequiredServiceBounded { param($Name) $script:events+='start'; -not $script:fail }
$script:startType='Disabled'; $script:denied=$true; $script:approve=$true; $script:fail=$false
foreach ($mode in 'dry','whatif','decline','success','failure','other-error','not-disabled') {
    $script:events=@(); $script:aceDone=$false; $script:dry=$mode -eq 'dry'; $script:approve=$mode -ne 'decline'
    $script:fail=$mode -eq 'failure'; $script:denied=$mode -ne 'other-error'
    $script:startType=if ($mode -eq 'not-disabled') {'Manual'} else {'Disabled'}
    $result=Enable-RequiredService -Name Example -PassThru -WhatIf:($mode -eq 'whatif')
    if ($mode -eq 'success') { Assert (($script:events -join ',') -eq 'backup,ownership,ace,svc:Automatic,start') 'Repair order'; Assert $result 'Success result' }
    elseif ($mode -eq 'failure') { Assert (($script:events -join ',') -eq 'backup,ownership,ace,svc:Automatic,start,svc:Disabled,restore') 'Rollback order'; Assert (-not $result) 'Failure result' }
    elseif ($mode -eq 'not-disabled') { Assert (($script:events -join ',') -eq 'start') 'Only disabled services qualify' }
    else { Assert ($script:events.Count -eq 0) "Unexpected mutation: $mode" }
}
# Ordinary service operations do not invoke the opt-in required-service helper.
$script:events=@(); try { Set-Service -Name Ordinary -StartupType Automatic } catch {}
Assert ($script:events.Count -eq 0) 'Non-required operation triggered repair'
Write-Host 'Required service ACL mocked checks passed.'

foreach ($mode in 'success','full','dry','whatif','decline','sdset-failure','start-failure','other-error','unreadable') {
    $script:events=@(); $script:writes=@(); $script:reads=0; $script:saved=$null
    $script:aceDone=$false; $script:startType='Disabled'
    $script:dry=$mode -eq 'dry'; $script:approve=$mode -ne 'decline'
    $script:denied=$mode -ne 'other-error'; $script:fail=$mode -eq 'start-failure'
    $script:sdFail=$mode -eq 'sdset-failure'
    $script:objectSddl=$script:originalSddl
    if ($mode -eq 'full') { $script:objectSddl=$script:fullSddl }
    if ($mode -eq 'unreadable') { $script:objectSddl='invalid' }
    $result=Enable-RequiredService -Name Example -PassThru -WhatIf:($mode -eq 'whatif')
    if ($mode -eq 'success') {
        Assert $result 'Object repair result'
        Assert ($script:saved -ceq $script:originalSddl) 'Original snapshot'
        Assert ($script:writes.Count -eq 1) 'One sdset'
        $parsed=ConvertFrom-ServiceObjectSddl $script:writes[0]
        $ba=@($parsed.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier.Value -eq 'S-1-5-32-544' })
        Assert ($ba[0].AccessMask -eq 0xF01FF) 'Administrators full control'
        Assert (($script:writes[0] -split 'S:',2)[1] -ceq ($script:originalSddl -split 'S:',2)[1]) 'SACL preserved'
        foreach ($ace in '(A;;CCLCLORC;;;AU)','(A;;CCDCLCSWRPLORCWDWO;;;SY)','(A;;CCLCLO;;;BU)') {
            Assert ($script:writes[0].Contains($ace)) "Other ACE preserved: $ace"
        }
        Assert (($script:events -join ',') -eq 'svc:Automatic,start') 'Object cause skips registry'
    } elseif ($mode -eq 'full') {
        Assert ($script:writes.Count -eq 0) 'Full control unchanged'
        Assert ($script:events -contains 'ownership') 'Registry fallback'
    } elseif ($mode -in @('sdset-failure','start-failure')) {
        Assert (-not $result) 'Failure result'
        Assert ($script:writes.Count -eq 2) 'Rollback attempted'
        Assert ($script:writes[1] -ceq $script:originalSddl) 'Exact original restored'
        Assert (-not ($script:events -contains 'ownership')) 'No registry fallback on failure'
    } else {
        Assert (-not $result) "No success: $mode"
        Assert ($script:writes.Count -eq 0) "No writes: $mode"
        Assert ($script:events.Count -eq 0) "No registry repair: $mode"
        if ($mode -eq 'other-error') { Assert ($script:reads -eq 0) 'Non-denied skips ACL inspection' }
    }
}
Write-Host 'Service object ACL mocked checks passed (native SDDL parsing requires Windows).'
