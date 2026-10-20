[CmdletBinding(SupportsShouldProcess)]
param()

# Detection only - nothing here changes the system. Every practice image
# walkthrough scores persistence, prohibited software/files and bad
# permissions that are too scenario-specific (or too easy to get wrong) to
# delete automatically, but are quick to *find*. Findings go to the log and
# to state\<run>\SystemAudit\findings.txt as a prioritized to-do list.

Write-Log -Level Info 'System Audit: scanning (read-only).'
$findings = [System.Collections.Generic.List[string]]::new()
function Add-Finding {
	param([string]$Area, [string]$Text)
	$findings.Add("[$Area] $Text")
	Write-Log -Level Warn "[$Area] $Text"
}

function Test-MicrosoftSigned {
	param([string]$Path)
	if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
	$sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction SilentlyContinue
	return $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation'
}

function Resolve-BinaryPath {
	# Registry/command-line path -> file on disk (expands env vars, strips
	# quotes and arguments, resolves bare DLL names against System32).
	param([string]$Raw)
	if (-not $Raw) { return $null }
	$expanded = [Environment]::ExpandEnvironmentVariables($Raw.Trim())
	if ($expanded -match '^"([^"]+)"') { $expanded = $Matches[1] }
	elseif ($expanded -match '^(.+?\.(exe|dll|sys))\b') { $expanded = $Matches[1] }
	$expanded = $expanded -replace '^\\SystemRoot\\', "$env:windir\" -replace '^\\\?\?\\', ''
	if ($expanded -notmatch '\\') { $expanded = Join-Path "$env:windir\System32" $expanded }
	return $expanded
}

# Scoring engines' own autostarts (CyberPatriot CSS, Aeacus) - never findings.
$scoringPaths = '^[A-Za-z]:\\(aeacus|CyberPatriot)\\'

# Should an autostart command be reported? Scripts and script hosts always
# are (that's how planted backdoors usually start); binaries only when they
# aren't validly signed - signed updaters (OneDrive, Edge, VMware) are noise.
function Test-SuspiciousCommand {
	param([string]$Command)
	if (-not $Command) { return $false }
	$expanded = [Environment]::ExpandEnvironmentVariables($Command)
	if ($expanded -match $scoringPaths) { return $false }
	if ($expanded -match '\.(bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf)\b' -or
		$expanded -match '^\W*(\S*\\)?(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?\W') { return $true }
	$path = Resolve-BinaryPath $Command
	if (-not (Test-Path -LiteralPath $path)) { return $Command -notmatch '%' }  # unresolvable per-user path: skip
	return (Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue).Status -ne 'Valid'
}

#
# Shares: anything beyond the admin/default ones, and anything open to Everyone.
#
$defaultShares = '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|NETLOGON|SYSVOL)$'
foreach ($share in (Get-SmbShare -ErrorAction SilentlyContinue)) {
	if ($share.Name -notmatch $defaultShares) {
		Add-Finding 'Shares' "Non-default share '$($share.Name)' -> $($share.Path) (check the README; remove if not required)."
	}
	$open = Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue |
		Where-Object { $_.AccountName -match 'Everyone|ANONYMOUS' -and $_.AccessControlType -eq 'Allow' }
	foreach ($ace in $open) { Add-Finding 'Shares' "'$($share.Name)' grants $($ace.AccountName) $($ace.AccessRight)." }
}

#
# Services: hidden from the service manager (registry-only), binaries in
# user-writable places, and service permissions that let non-admins
# reconfigure them.
#
$visible = @{}
Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $visible[$_.Name] = $true }
foreach ($key in (Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
	$type = $key.GetValue('Type')
	$image = $key.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
	if ($type -in 16, 32 -and $image -and -not $visible.ContainsKey($key.PSChildName)) {
		Add-Finding 'Services' "Service '$($key.PSChildName)' exists in the registry but is hidden from the service list (SDDL-hidden?): $image"
	}
	$imagePath = Resolve-BinaryPath $image
	if (($image -match '\\(Users|Temp|ProgramData|Public|AppData)\\' -or $image -match '\\Windows\\Temp\\') -and
		(Test-Path -LiteralPath $imagePath) -and -not (Test-MicrosoftSigned $imagePath)) {
		Add-Finding 'Services' "Service '$($key.PSChildName)' runs from a user-writable location: $image"
	}
}
# Rights that let a principal reconfigure/replace a service (as SDDL codes).
$dangerousRights = 'GA', 'GW', 'WD', 'WO', 'DC', 'SD'
foreach ($svc in (Get-Service -ErrorAction SilentlyContinue)) {
	$sddl = (sc.exe sdshow $svc.Name 2>$null | Out-String).Trim()
	foreach ($ace in [regex]::Matches($sddl, '\(A;[^;]*;([A-Z]+);[^;]*;[^;]*;(WD|AU|BU|IU|AN)\)')) {
		$rights = $ace.Groups[1].Value -split '(?<=\G..)' | Where-Object { $_ }
		$hits = @($rights | Where-Object { $_ -in $dangerousRights })
		if ($hits) { Add-Finding 'Services' "Service '$($svc.Name)' lets $($ace.Groups[2].Value) modify it ($($hits -join ',')): $($ace.Value)" }
	}
}

#
# Code that loads into security-sensitive processes: AMSI providers, SIP
# (signature verification) providers, LSA packages. Anything not signed by
# Microsoft deserves a look.
#
foreach ($p in (Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue)) {
	$dll = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$($p.PSChildName)\InprocServer32" -ErrorAction SilentlyContinue).'(default)'
	$path = Resolve-BinaryPath $dll
	if (-not (Test-MicrosoftSigned $path)) { Add-Finding 'Malware' "AMSI provider $($p.PSChildName) loads a non-Microsoft DLL: $path" }
}
$sipRoot = 'HKLM:\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0'
foreach ($func in (Get-ChildItem -Path $sipRoot -ErrorAction SilentlyContinue | Where-Object PSChildName -like 'CryptSIPDll*')) {
	foreach ($entry in (Get-ChildItem -Path $func.PSPath -ErrorAction SilentlyContinue)) {
		$path = Resolve-BinaryPath $entry.GetValue('Dll')
		if ($path -and -not (Test-MicrosoftSigned $path)) {
			Add-Finding 'Malware' "SIP provider $($func.PSChildName)\$($entry.PSChildName) uses a non-Microsoft DLL: $path"
		}
	}
}
$lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
$lsaDefaults = @{
	'Authentication Packages' = @('msv1_0')
	'Notification Packages'   = @('scecli', 'rassfm')
	'Security Packages'       = @('', '""', 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudAP', 'negoexts', 'livessp')
}
foreach ($name in $lsaDefaults.Keys) {
	$extra = @($lsa.$name | Where-Object { $_ -and $_ -notin $lsaDefaults[$name] })
	if ($extra) { Add-Finding 'Malware' "LSA '$name' has non-default entries: $($extra -join ', ')" }
}

#
# Autostart / hijack points.
#
$winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($winlogon.Shell -and $winlogon.Shell -ne 'explorer.exe') { Add-Finding 'Persistence' "Winlogon Shell is '$($winlogon.Shell)' (expected explorer.exe)." }
if ($winlogon.Userinit -and $winlogon.Userinit.TrimEnd(',').Trim() -notmatch '^[A-Za-z]:\\Windows\\system32\\userinit\.exe$') {
	Add-Finding 'Persistence' "Winlogon Userinit is '$($winlogon.Userinit)' (expected C:\Windows\system32\userinit.exe,)."
}
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in (Get-ChildItem -Path $ifeo -ErrorAction SilentlyContinue)) {
	$dbg = $k.GetValue('Debugger')
	if ($dbg) { Add-Finding 'Persistence' "IFEO Debugger on $($k.PSChildName): $dbg" }
}
foreach ($k in (Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue)) {
	$mon = $k.GetValue('MonitorProcess')
	if ($mon) { Add-Finding 'Persistence' "SilentProcessExit monitor on $($k.PSChildName) launches: $mon" }
}
$dnsPlugin = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' -Name ServerLevelPluginDll -ErrorAction SilentlyContinue).ServerLevelPluginDll
if ($dnsPlugin) { Add-Finding 'Persistence' "DNS server loads plugin DLL: $dnsPlugin (ServerLevelPluginDll)" }

$runHives = @('HKLM:') + @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
		Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($hive in $runHives) {
	foreach ($sub in 'Run', 'RunOnce') {
		$key = "$hive\SOFTWARE\Microsoft\Windows\CurrentVersion\$sub"
		$props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
		if (-not $props) { continue }
		foreach ($prop in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
			if (Test-SuspiciousCommand "$($prop.Value)") {
				Add-Finding 'Autoruns' "$sub ($($hive -replace '^Registry::HKEY_USERS\\', '')): $($prop.Name) = $($prop.Value)"
			}
		}
	}
}
$startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
	@(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
		ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
foreach ($dir in $startupDirs) {
	Get-ChildItem -Path $dir -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' |
		ForEach-Object { Add-Finding 'Autoruns' "Startup folder item: $($_.FullName)" }
}
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
	$commands = @($_.Actions | Where-Object { $_.Execute } | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() })
	if (@($commands | Where-Object { Test-SuspiciousCommand $_ }).Count -gt 0) {
		Add-Finding 'Autoruns' "Scheduled task $($_.TaskPath)$($_.TaskName) [$($_.State)]: $($commands -join ' ; ')"
	}
}

#
# Network listeners owned by something other than a Windows binary.
#
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique | ForEach-Object {
	$proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
	$path = $proc.Path
	if ($path -and $path -notlike "$env:windir\*") {
		Add-Finding 'Network' "Port $($_.LocalPort) is listened on by $($proc.ProcessName) ($path)."
	}
}

#
# Installed software commonly prohibited on images (hacking, remote access,
# P2P). Presence isn't proof - the README decides - so this only flags.
#
Get-SuspectSoftware | ForEach-Object {
	Add-Finding 'Software' "Installed: $($_.DisplayName) $($_.DisplayVersion) ($($_.Publisher)) - check against the README."
}

#
# Media and archives in user profiles - the usual "prohibited files" points.
# Capped so a big profile can't flood the log; the full list goes to file.
#
$mediaExt = '.mp3', '.mp4', '.wav', '.flac', '.ogg', '.m4a', '.aac', '.wma', '.avi', '.mkv', '.mov', '.wmv', '.zip', '.7z', '.rar', '.tar', '.gz'
$media = @(Get-ChildItem -Path "$env:SystemDrive\Users" -Recurse -File -Force -ErrorAction SilentlyContinue |
		Where-Object { $_.Extension -in $mediaExt -and $_.FullName -notmatch '\\AppData\\(Local\\(Microsoft|Packages|Temp)|Roaming\\Microsoft)\\' -and
			$_.FullName -notmatch '\\\.[^\\]+\\' })  # skip tool caches in dot-folders (.m2, .gradle, .vscode)
foreach ($f in ($media | Select-Object -First 50)) { Add-Finding 'Files' "Media/archive: $($f.FullName)" }
if ($media.Count -gt 50) { Add-Finding 'Files' "...and $($media.Count - 50) more media/archive files (see findings.txt)." }

#
# PATH directories non-admins can write to (planted-binary hijack).
#
$pathDirs = ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') | Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $pathDirs) {
	$expanded = [Environment]::ExpandEnvironmentVariables($dir)
	if (-not (Test-Path -LiteralPath $expanded)) { continue }
	$writable = (Get-Acl -LiteralPath $expanded -ErrorAction SilentlyContinue).Access | Where-Object {
		$_.AccessControlType -eq 'Allow' -and $_.IdentityReference -match 'Everyone|BUILTIN\\Users|Authenticated Users' -and
		$_.FileSystemRights -match 'Write|Modify|FullControl|CreateFiles'
	}
	if ($writable) { Add-Finding 'Permissions' "PATH folder writable by $(@($writable.IdentityReference) -join ', '): $expanded" }
}

#
# Defender's own service - a swapped binary or broken dependency keeps it
# from starting, and it can't be fixed by the Defender category.
#
$wd = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' -ErrorAction SilentlyContinue
if ($wd) {
	$wdExe = Resolve-BinaryPath $wd.ImagePath
	if ($wdExe -notmatch 'MsMpEng\.exe$' -or -not (Test-Path -LiteralPath $wdExe)) { Add-Finding 'Defender' "WinDefend ImagePath looks wrong: $($wd.ImagePath)" }
	if (@($wd.DependOnService) -join ',' -ne 'RpcSs') { Add-Finding 'Defender' "WinDefend DependOnService is '$(@($wd.DependOnService) -join ',')' (expected RpcSs)." }
	if ($null -ne $wd.LaunchProtected -and $wd.LaunchProtected -ne 3) { Add-Finding 'Defender' "WinDefend LaunchProtected is $($wd.LaunchProtected) (expected 3 = protected process)." }
}

$dir = Join-Path (Get-StateRoot) 'SystemAudit'
New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null
# @() on both sides: List[string] + array has no op_Addition in PowerShell 5.1.
@($findings) + @($media | Select-Object -Skip 50 | ForEach-Object { "[Files] $($_.FullName)" }) |
	Set-Content -Path (Join-Path $dir 'findings.txt') -WhatIf:$false
Write-Log -Level Info "System Audit: $($findings.Count) finding(s), written to $dir\findings.txt."
