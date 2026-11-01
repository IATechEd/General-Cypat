$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
function Assert($Condition, $Message) { if (-not $Condition) { throw $Message } }
foreach ($file in @('active-directory/ActiveDirectory','service-config/ServiceConfig','admin-templates/AdminTemplates','audit-policy/AuditPolicy')) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root "scripts/$file.ps1"), [ref]$null, [ref]$null)
    foreach ($name in @('Get-NspiHeuristics','Select-UnsafeGpoAces','Test-DhcpServerNameProtectionNeeded','Test-MachinePathWritable','Get-SafeMachinePath','Test-UnsafeEvtxAce','Invoke-ADFix','Invoke-ServiceFixes')) {
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
        if ($fn) { Invoke-Expression $fn.Extent.Text }
    }
}
Assert ((Get-NspiHeuristics '123456729') -eq '123456709') 'NSPI must preserve all other characters'
Assert ((Get-NspiHeuristics '12') -eq '12000000') 'NSPI padding'
Assert ((Get-NspiHeuristics '00000000') -eq '00000000') 'NSPI no-op'
$protected = @('S-1-5-18','S-1-5-32-544','S-1-3-0','S-1-5-9') + @(512,519,520,516 | ForEach-Object { "S-1-5-21-1-2-3-$_" })
function Ace($Sid, $Rights, $Type='Allow', $ObjectType='') {
    [pscustomobject]@{ Sid=$Sid; Rights=$Rights; Type=$Type; ObjectType=$ObjectType; Name='Domain Admins' }
}
foreach ($sid in $protected) {
    Assert (@(Select-UnsafeGpoAces @((Ace $sid 'GenericAll')) $protected).Count -eq 0) "Protected SID $sid"
}
foreach ($rights in @('GenericAll','GenericWrite','WriteDacl','WriteOwner','WriteProperty','CreateChild','DeleteChild','Delete','DeleteTree')) {
    Assert (@(Select-UnsafeGpoAces @((Ace 'S-1-5-11' $rights)) $protected).Count -eq 1) "Select $rights by SID despite protected display name"
}
$clean = @((Ace 'S-1-5-11' 'GenericRead, ExtendedRight, ReadProperty, ReadControl'), (Ace 'S-1-5-11' 'GenericAll' 'Deny'), (Ace 'S-1-5-11' 'WriteProperty' 'Allow' ([guid]::NewGuid().ToString())))
Assert (@(Select-UnsafeGpoAces $clean $protected).Count -eq 0) 'Read/apply/property-specific/deny preservation and clean idempotence'
foreach ($rights in @('FullControl','Modify','Write','Delete','ChangePermissions','TakeOwnership')) {
    Assert (@(Select-UnsafeGpoAces @((Ace 'S-1-5-11' $rights)) $protected -Sysvol).Count -eq 1) "SYSVOL $rights"
}
Assert (@(Select-UnsafeGpoAces @((Ace 'S-1-5-11' 'ReadAndExecute, Synchronize')) $protected -Sysvol).Count -eq 0) 'SYSVOL read preservation'
$source = Get-Content (Join-Path $root 'scripts/active-directory/ActiveDirectory.ps1') -Raw
Assert ($source -notmatch 'Set-GPPermission') 'GPO repair must not use GroupPolicy permission cmdlets'
Assert ($source -notmatch '-PermissionLevel None|Set-GPPermission[^\r\n]*-Replace') 'Forbidden GPO permission operations'
$path = '%SystemRoot%\System32;C:\temp;C:\Tools;C:\Users\one\bin;C:\ProgramData\Microsoft\bin;C:\ProgramData\other;C:\tmp'
$safe = '%SystemRoot%\System32;C:\Tools;C:\ProgramData\Microsoft\bin'
Assert ((Get-SafeMachinePath $path) -ceq $safe) 'PATH order and expansion strings'
Assert ((Get-SafeMachinePath $safe) -ceq $safe) 'PATH idempotence'
foreach ($sid in @('S-1-1-0','S-1-5-32-545','S-1-5-11','S-1-5-4')) {
    Assert (Test-UnsafeEvtxAce $sid 'Allow' 2032127) 'FullControl selection'
    Assert (-not (Test-UnsafeEvtxAce $sid 'Allow' 131209)) 'Read preservation'
    Assert (-not (Test-UnsafeEvtxAce $sid 'Deny' 2032127)) 'Deny preservation'
}
foreach ($sid in @('S-1-5-18','S-1-5-32-544','S-1-5-80-1-2-3-4-5')) { Assert (-not (Test-UnsafeEvtxAce $sid 'Allow' 2032127)) 'Protected event log principal' }
Assert (Test-DhcpServerNameProtectionNeeded ([pscustomobject]@{NameProtection=$false})) 'DHCP false'
Assert (-not (Test-DhcpServerNameProtectionNeeded ([pscustomobject]@{NameProtection=$true}))) 'DHCP idempotence'
Assert (-not (Test-DhcpServerNameProtectionNeeded $null)) 'DHCP unknown'
function Test-DryRun { $script:preview }
function Test-Unattended { $script:unattended }
function Confirm-Action { throw 'Unexpected prompt' }
foreach ($mode in @('preview','unattended')) {
    $script:preview = $mode -eq 'preview'; $script:unattended = $mode -eq 'unattended'
    $script:writes = 0
    Invoke-ADFix 'test' -Action { $script:writes++ }
    Invoke-ServiceFixes 'test' @(@{Label='test';Action={ $script:writes++ }})
    Assert ($script:writes -eq 0) "Writes in $mode"
}
Write-Host 'DC hardening batch 2 helper and wrapper tests passed.'
