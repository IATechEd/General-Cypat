$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/Persistence.psm1') -Force
function Rule($Sid, $Type, $Rights) { [pscustomobject]@{ IdentityReference=$Sid; AccessControlType=$Type; RegistryRights=[Security.AccessControl.RegistryRights]$Rights } }
$readOnly = Get-SystemRegistryWriteEvidence -Rules @((Rule 'S-1-5-18' 'Allow' 'ReadKey'), (Rule 'S-1-5-32-544' 'Allow' 'ReadKey'))
if (-not $readOnly.Complete -or $readOnly.HasAllow -or $readOnly.HasDeny) { throw 'Read-only SYSTEM evidence misclassified.' }
$full = Get-SystemRegistryWriteEvidence -Rules @((Rule 'S-1-5-18' 'Allow' 'FullControl'))
if (-not $full.HasAllow -or $full.HasDeny) { throw 'SYSTEM FullControl must include SetValue.' }
$denied = Get-SystemRegistryWriteEvidence -Rules @((Rule 'S-1-5-18' 'Allow' 'FullControl'), (Rule 'S-1-5-18' 'Deny' 'SetValue'))
if (-not $denied.HasAllow -or -not $denied.HasDeny) { throw 'Explicit deny evidence was lost.' }
$groupOnly = Get-SystemRegistryWriteEvidence -Rules @((Rule 'S-1-5-32-544' 'Allow' 'FullControl'))
if ($groupOnly.HasAllow) { throw 'A group ACE must not be presented as a direct SYSTEM ACE.' }
$childOnly = Rule 'S-1-5-18' 'Allow' 'FullControl'
$childOnly | Add-Member PropagationFlags ([Security.AccessControl.PropagationFlags]::InheritOnly)
if ((Get-SystemRegistryWriteEvidence -Rules @($childOnly)).HasAllow) { throw 'Inherit-only ACEs do not grant access to this key.' }
Write-Host 'Service registry permission evidence checks passed.'
