$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot/../lib/DomainPolicy.psm1" -Force
$m = Get-Module DomainPolicy
& $m {
    function Assert($Condition, $Message) { if (-not $Condition) { throw $Message } }
    $path = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity'
    $text = "; comment`r`n[Unicode]`r`nUnicode=yes`r`n[Registry Values]`r`n${path}=4,1`r`n[Unknown]`r`nkeep=me`r`n"
    Assert ((ConvertTo-GptTmplText (Read-GptTmpl $text)) -ceq $text) 'Round trip'
    $updated = Update-GptRegistryText $text $path.ToLowerInvariant() '4,2'
    Assert ($updated.Contains('=4,2') -and $updated.Contains("[Unknown]`r`nkeep=me")) 'Replace and preserve'
    Assert ((Update-GptRegistryText '[Unknown]' $path '4,2').Contains('[Registry Values]')) 'Add section'
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($root)
    try {
        $script:files = [pscustomobject]@{ Template = Join-Path $root 'GptTmpl.inf'; Ini = Join-Path $root 'GPT.INI'; Guid = '{6AC1786C-016F-11D2-945F-00C04FB984F9}' }
        function Get-GpoFiles { param($GpoGuid) $script:files }
        function Get-GpoVersionNumber { param($GpoGuid) $script:version }
        function Test-DryRun { $script:dry }
        function Set-GpoVersionNumber {
            param($GpoGuid, $Version)
            Assert (@(Get-ChildItem $script:backupRoot -Recurse -Filter GptTmpl.inf).Count -gt 0) 'Backup before AD write'
            if ($script:fail) { throw 'Injected AD failure' }
            $script:version = $Version
        }
        $script:backupRoot = Join-Path $root 'snapshots'
        $args = @{ GpoGuid = $files.Guid; Path = $path; Type = 'DWord'; Value = 2; SnapshotDir = $backupRoot }
        foreach ($start in @(22, 65558)) {
            [IO.File]::WriteAllText($files.Template, $text, [Text.Encoding]::Unicode)
            [IO.File]::WriteAllText($files.Ini, "[General]`r`nVersion=$start", [Text.Encoding]::ASCII)
            $script:version = $start
            Set-GptTmplRegistryValue @args
            Assert ($version -eq ($start + 1)) 'Version arithmetic'
            Assert ((Get-GptTmplRegistryValue $files.Guid $path) -eq '4,2') 'Read back'
            $bytes = [IO.File]::ReadAllBytes($files.Template)
            Assert ($bytes[0] -eq 255 -and $bytes[1] -eq 254) 'UTF16 BOM'
            Set-GptTmplRegistryValue @args
            Assert ($version -eq ($start + 1)) 'Idempotence'
        }
        [IO.File]::WriteAllText($files.Template, $text, [Text.Encoding]::Unicode)
        $original = [Convert]::ToBase64String([IO.File]::ReadAllBytes($files.Template))
        $iniOriginal = [IO.File]::ReadAllText($files.Ini)
        $script:fail = $true
        $caught = $false
        try { Set-GptTmplRegistryValue @args } catch { $caught = $true }
        Assert $caught 'Failure propagated'
        Assert ([Convert]::ToBase64String([IO.File]::ReadAllBytes($files.Template)) -eq $original) 'Rollback bytes'
        Assert ([IO.File]::ReadAllText($files.Ini) -eq $iniOriginal) 'Rollback INI'
        $script:dry = $true
        Set-GptTmplRegistryValue @args
        $script:dry = $false
        Set-GptTmplRegistryValue @args -WhatIf
        Assert ([Convert]::ToBase64String([IO.File]::ReadAllBytes($files.Template)) -eq $original) 'Preview unchanged'
        $script:fail = $false
        $blocked = Join-Path $root 'not-a-directory'
        [IO.File]::WriteAllText($blocked, 'blocked')
        $args.SnapshotDir = $blocked
        $caught = $false
        try { Set-GptTmplRegistryValue @args } catch { $caught = $true }
        Assert $caught 'Backup failure refuses update'
        Assert ([Convert]::ToBase64String([IO.File]::ReadAllBytes($files.Template)) -eq $original) 'Backup failure unchanged'
    } finally { [IO.Directory]::Delete($root, $true) }
}
Write-Host 'DomainPolicy tests passed'
