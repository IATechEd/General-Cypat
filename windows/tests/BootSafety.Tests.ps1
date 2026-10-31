# Mocked boot-policy checks; no boot settings or volumes are changed.
$ErrorActionPreference = 'Stop'
$source = Get-Content (Join-Path $PSScriptRoot '../scripts/admin-templates/AdminTemplates.ps1') -Raw
$start = $source.IndexOf('# DEP AlwaysOn')
$end = $source.IndexOf('# Exploit Protection system defaults', $start)
if ($start -lt 0 -or $end -lt 0) { throw 'Cannot locate boot-policy block.' }
$block = [scriptblock]::Create("[CmdletBinding(SupportsShouldProcess)]param()`n" + $source.Substring($start, $end - $start))
function Write-Log { param($Level, $Message) $global:messages += $Message }
function Test-DryRun { return $global:dryRun }
function Confirm-Action { param($Question) $global:questions += $Question; return $global:approve }
function Get-BitLockerVolume {
    [CmdletBinding()] param($MountPoint)
    $global:queryCalls++
    if ($global:mode -eq 'error') { throw 'Unable to query volume.' }
    if ($global:mode -eq 'missing') { return }
    if ($global:mode -eq 'encrypted') { [pscustomobject]@{ ProtectionStatus='On'; VolumeStatus='FullyEncrypted' }; return }
    if ($global:mode -eq 'suspended') { [pscustomobject]@{ ProtectionStatus='Off'; VolumeStatus='FullyEncrypted' }; return }
    if ($global:mode -eq 'unknown') { [pscustomobject]@{ ProtectionStatus='Off'; VolumeStatus=$null }; return }
    [pscustomobject]@{ ProtectionStatus='Off'; VolumeStatus='FullyDecrypted' }
}
function bcdedit {
    if ($args -contains '/enum') { return @('Windows Boot Loader', 'nx OptIn') }
    if ($args -contains '/set') { $global:bootWrites++; $global:LASTEXITCODE=0 }
}
foreach ($mode in 'error', 'missing', 'encrypted', 'suspended', 'unknown') {
    $global:mode=$mode; $global:approve=$true; $global:bootWrites=0; $global:questions=@(); $global:messages=@()
    & $block
    if ($global:bootWrites -or $global:questions.Count -or @($global:messages | Where-Object { $_ -match 'unencrypted|unverified' }).Count -eq 0) { throw "$mode must not offer or change boot configuration." }
}
$global:mode='decrypted'; $global:approve=$false; $global:bootWrites=0; $global:questions=@(); $global:messages=@()
& $block
if ($global:bootWrites -or $global:questions.Count -ne 1) { throw 'A verified decrypted disk must still require confirmation.' }
$global:approve=$true; $global:bootWrites=0; $global:questions=@(); $global:queryCalls=0
& $block -WhatIf
if ($global:bootWrites -or $global:queryCalls -or $global:questions.Count) { throw 'WhatIf must skip the boot check and change.' }
$global:dryRun=$true; $global:bootWrites=0; $global:queryCalls=0
& $block
if ($global:bootWrites -or $global:queryCalls) { throw 'Dry-run mode must skip the boot check and change.' }
$global:dryRun=$false
$global:bootWrites=0
& $block
if ($global:bootWrites -ne 1) { throw 'A verified, approved boot change should remain available.' }
Write-Host 'Boot configuration safety checks passed.'
