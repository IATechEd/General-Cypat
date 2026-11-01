# Security template editing deliberately retains every unrelated line.
function Read-GptTmpl {
    param([AllowEmptyString()][string]$Text)
    [pscustomobject]@{ Lines = [regex]::Split($Text, '\r\n|\n|\r'); NewLine = $(if ($Text.Contains("`r`n")) { "`r`n" } else { "`n" }) }
}
function ConvertTo-GptTmplText {
    param($Document)
    $Document.Lines -join $Document.NewLine
}
function Update-GptRegistryText {
    param([string]$Text, [string]$Path, [string]$Data)
    $doc = Read-GptTmpl $Text
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $section = ''; $found = $false; $insert = -1
    foreach ($line in $doc.Lines) {
        if ($line -match '^\s*\[([^]]+)\]\s*$') {
            if ($section -ieq 'Registry Values' -and $insert -lt 0) { $insert = $lines.Count }
            $section = $Matches[1]
        }
        if ($section -ieq 'Registry Values' -and $line -match '^\s*([^;=][^=]*)=(.*)$' -and $Matches[1].Trim() -ieq $Path) {
            if (-not $found) { $lines.Add("$Path=$Data"); $found = $true }
        } else { $lines.Add($line) }
    }
    if (-not $found) {
        if ($section -ieq 'Registry Values') { $insert = $lines.Count }
        if ($insert -lt 0) { $lines.Add('[Registry Values]'); $insert = $lines.Count }
        $lines.Insert($insert, "$Path=$Data")
    }
    $doc.Lines = $lines.ToArray()
    ConvertTo-GptTmplText $doc
}
function Get-GpoFiles {
    param([string]$GpoGuid)
    $id = '{' + ([guid]$GpoGuid).ToString().ToUpperInvariant() + '}'
    $root = Join-Path $env:SystemRoot "SYSVOL\domain\Policies\$id"
    [pscustomobject]@{ Template = Join-Path $root 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'; Ini = Join-Path $root 'GPT.INI'; Guid = $id }
}
function Get-GpoEntry {
    param($GpoGuid)
    $root = [ADSI]'LDAP://RootDSE'
    [ADSI]("LDAP://CN=$GpoGuid,CN=Policies,CN=System," + [string]$root.defaultNamingContext)
}
function Get-GpoVersionNumber { param($GpoGuid) $entry = Get-GpoEntry $GpoGuid; [long]$entry.Properties['versionNumber'][0] }
function Set-GpoVersionNumber { param($GpoGuid, [long]$Version) $entry = Get-GpoEntry $GpoGuid; $entry.Put('versionNumber', [int]$Version); $entry.SetInfo() }   # ADSI needs a 32-bit integer; an Int64 fails with E_FAIL
function Read-GpoText {
    param($Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $encoding = New-Object Text.UTF8Encoding($false, $true)
    $skip = 0
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254) { $encoding = [Text.Encoding]::Unicode; $skip = 2 }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 254 -and $bytes[1] -eq 255) { $encoding = [Text.Encoding]::BigEndianUnicode; $skip = 2 }
    elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) { $encoding = New-Object Text.UTF8Encoding($true); $skip = 3 }
    [pscustomobject]@{ Text = $encoding.GetString($bytes, $skip, $bytes.Length - $skip); Encoding = $encoding }
}
function Write-GpoAtomic {
    param($Path, $Text, $Encoding)
    $temp = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try { [IO.File]::WriteAllText($temp, $Text, $Encoding); [IO.File]::Replace($temp, $Path, $temp + ".previous") }
    finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }; if ([IO.File]::Exists($temp + ".previous")) { [IO.File]::Delete($temp + ".previous") } }
}
function Get-GptTmplRegistryValue {
    param([string]$GpoGuid, [string]$Path)
    $text = Read-GpoText (Get-GpoFiles $GpoGuid).Template
    $section = ''
    foreach ($line in (Read-GptTmpl $text.Text).Lines) {
        if ($line -match '^\s*\[([^]]+)\]\s*$') { $section = $Matches[1] }
        elseif ($section -ieq 'Registry Values' -and $line -match '^\s*([^;=][^=]*)=(.*)$' -and $Matches[1].Trim() -ieq $Path) { return $Matches[2] }
    }
}
function Set-GptTmplRegistryValue {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$GpoGuid, [Parameter(Mandatory)][string]$Path,
        [ValidateSet('DWord','String')][string]$Type, [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$SnapshotDir)
    if ($Path -notmatch '^MACHINE\\' -or $Path -match '[\r\n=]') { throw 'Invalid machine registry path.' }
    if ($Type -eq 'DWord') { $data = '4,' + ([uint32]$Value).ToString([Globalization.CultureInfo]::InvariantCulture) }
    else { if ([string]$Value -match '[\r\n"]') { throw 'Unsupported string characters.' }; $data = '1,"' + [string]$Value + '"' }
    if ((Get-Command Test-DryRun -ErrorAction SilentlyContinue) -and (Test-DryRun)) { Write-Host "What if: Update GPO $GpoGuid registry value $Path"; return }
    if (-not $PSCmdlet.ShouldProcess($GpoGuid, "Update security template $Path")) { return }
    $files = Get-GpoFiles $GpoGuid
    $template = Read-GpoText $files.Template
    if ((Get-GptTmplRegistryValue $GpoGuid $Path) -ceq $data) { return }
    $ini = Read-GpoText $files.Ini
    $match = [regex]::Matches($ini.Text, '(?im)^Version=(\d+)\s*$')
    if ($match.Count -ne 1) { throw 'GPT.INI must have one Version entry.' }
    $old = [long]$match[0].Groups[1].Value
    if ($old -ne (Get-GpoVersionNumber $files.Guid)) { throw 'SYSVOL and AD versions disagree; refusing update.' }
    $next = ($old -band 4294901760L) -bor (($old + 1) -band 65535)
    $newText = Update-GptRegistryText $template.Text $Path $data
    $newIni = [regex]::Replace($ini.Text, '(?im)^Version=\d+', "Version=$next")
    $backup = Join-Path $SnapshotDir ($files.Guid + '-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($backup)
    $bt = Join-Path $backup 'GptTmpl.inf'; $bi = Join-Path $backup 'GPT.INI'
    [IO.File]::Copy($files.Template, $bt, $false)
    [IO.File]::Copy($files.Ini, $bi, $false)
    try {
        Write-GpoAtomic $files.Template $newText $template.Encoding
        Write-GpoAtomic $files.Ini $newIni $ini.Encoding
        Set-GpoVersionNumber $files.Guid $next
        if ((Get-GptTmplRegistryValue $GpoGuid $Path) -cne $data -or (Read-GpoText $files.Template).Text -cne $newText -or (Read-GpoText $files.Ini).Text -cne $newIni -or (Get-GpoVersionNumber $files.Guid) -ne $next) { throw 'GPO verification failed.' }
    } catch {
        $failure = $_
        $errors = @()
        try { $saved = Read-GpoText $bt; Write-GpoAtomic $files.Template $saved.Text $saved.Encoding } catch { $errors += $_ }
        try { $saved = Read-GpoText $bi; Write-GpoAtomic $files.Ini $saved.Text $saved.Encoding } catch { $errors += $_ }
        try { if ((Get-GpoVersionNumber $files.Guid) -ne $old) { Set-GpoVersionNumber $files.Guid $old } } catch { $errors += $_ }
        if ($errors.Count) { Write-Warning "GPO rollback incomplete; backups: $backup; $errors" }
        throw $failure
    }
}
Export-ModuleMember -Function Read-GptTmpl, ConvertTo-GptTmplText, Get-GptTmplRegistryValue, Set-GptTmplRegistryValue
