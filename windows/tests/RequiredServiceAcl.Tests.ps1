# Mock-only checks, compatible with Windows PowerShell 5.1 and Linux pwsh.
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../lib/Common.psm1'),[ref]$tokens,[ref]$errors)
if ($errors) { throw $errors }
foreach ($name in 'Enable-RequiredService','Repair-RequiredServiceAcl','Test-ServiceAccessDenied') {
    $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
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
