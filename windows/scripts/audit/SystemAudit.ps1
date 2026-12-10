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

foreach ($review in (Get-PersistenceReview)) { Add-Finding $review.Area $review.Finding }

# Additional read-only persistence checks. Each runs on its own so one collection
# failure becomes a coverage finding instead of aborting the audit.
$persistenceChecks = [ordered]@{
	'service command lines'  = { Get-ServiceCommandReview }
	'hidden local accounts'  = { Get-HiddenAccountReview }
	'accessibility binaries' = { Get-AccessibilityReview }
	'COM registrations'      = { Get-ComHijackReview }
	'extension DLLs'         = { Get-ExtensionDllReview }
	'hosts file'             = { Get-HostsFileReview }
	'root certificates'      = { Get-RootCertificateReview }
	'PowerShell modules'     = { Get-PowerShellModuleReview }
	'RDP shadow access'      = { Get-RdpShadowRuleReview }
	'extra fixed volumes'    = { Get-ExtraVolumeReview }
	'hidden scheduled tasks' = { Get-HiddenTaskReview }
	'driver signing'         = { Get-DriverReview }
	'masquerading binaries'  = { Get-MasqueradeReview }
	'browser extensions'     = { Get-BrowserExtensionReview }
	'BITS jobs'              = { Get-BitsJobReview }
	'proxy settings'         = { Get-ProxySettingReview }
	'Winsock and netsh DLLs' = { Get-NetworkProviderDllReview }
	'PowerShell history'     = { Get-PowerShellHistoryReview }
	'system folder binaries' = { Get-SystemFolderExecutableReview }
}
foreach ($checkName in $persistenceChecks.Keys) {
	try {
		foreach ($review in @(& $persistenceChecks[$checkName])) { if ($review) { Add-Finding $review.Area $review.Finding } }
	} catch { Add-Finding 'Audit coverage' "Persistence check '$checkName' could not complete: $($_.Exception.Message)" }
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
		Where-Object { $_.AccountName -match 'Everyone|ANONYMOUS' -and $_.AccessControlType -eq 'Allow' } |
		# Everyone:Read on a DC's NETLOGON/SYSVOL is the default.
		Where-Object { -not ($share.Name -in 'NETLOGON', 'SYSVOL' -and $_.AccessRight -eq 'Read') }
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
	if ($key.GetValue('Start') -eq 4 -and $key.PSChildName -in (@('EventLog', 'BFE', 'mpssvc', 'WinDefend', 'Dhcp') + @($Scenario.CriticalServices))) {
		try {
			$acl = $key.GetAccessControl()
			$evidence = Get-SystemRegistryWriteEvidence -Rules @($acl.Access)
			if ($evidence.Complete -and (-not $evidence.HasAllow -or $evidence.HasDeny)) {
				Add-Finding 'Service permissions' "Disabled critical service '$($key.PSChildName)': registry SYSTEM rules [$($evidence.Rules)] do not show an unopposed SetValue grant. Review $($key.Name) permissions if startup changes fail. Group/privilege effective access is not calculated; no ACL changes made."
			} elseif (-not $evidence.Complete) {
				Add-Finding 'Audit coverage' "Could not resolve all registry permission identities for disabled critical service '$($key.PSChildName)'. Review its ACL manually."
			}
		} catch { Add-Finding 'Audit coverage' "Could not inspect registry permissions for disabled critical service '$($key.PSChildName)'." }
	}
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
# AppInit_DLLs load into every GUI process.
foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
	$w = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
	if ($w.AppInit_DLLs) { Add-Finding 'Persistence' "AppInit_DLLs = '$($w.AppInit_DLLs)' (LoadAppInit_DLLs = $($w.LoadAppInit_DLLs)) in $key - loads into every program." }
}
# System PATH entries a normal user can write to, or that sit in user/temp
# folders: a planted DLL or exe there is run in place of the real one.
foreach ($dir in ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ } | Select-Object -Unique)) {
	$expanded = [Environment]::ExpandEnvironmentVariables($dir)
	if ($expanded -match '(?i)\\Users\\|\\Temp\\?|\\ProgramData\\|\\Public\\') { Add-Finding 'Persistence' "System PATH contains '$dir' (user/temp folder - check what's in it)." ; continue }
	if (-not (Test-Path -LiteralPath $expanded)) { continue }
	$weak = (Get-Acl -LiteralPath $expanded -ErrorAction SilentlyContinue).Access | Where-Object {
		$_.AccessControlType -eq 'Allow' -and $_.IdentityReference -match '(?i)Everyone|\\Users$|Authenticated Users|INTERACTIVE' -and
		$_.FileSystemRights -match 'FullControl|Modify|Write' }
	if ($weak) { Add-Finding 'Persistence' "System PATH folder '$expanded' is writable by $(@($weak | ForEach-Object { $_.IdentityReference } | Select-Object -Unique) -join ', ')." }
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
	foreach ($sub in 'Run', 'RunOnce', 'WOW6432Node\Run', 'WOW6432Node\RunOnce') {
		# WOW6432Node belongs above Microsoft, not below CurrentVersion.
		$key = "$hive\SOFTWARE\Microsoft\Windows\CurrentVersion\$sub"
		if ($sub -like 'WOW6432Node\*') { $key = "$hive\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\$($sub -replace '^WOW6432Node\\', '')" }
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
Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
	$commands = @($_.Actions | Where-Object { $_.Execute } | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() })
	if (@($commands | Where-Object { Test-SuspiciousCommand $_ }).Count -gt 0) {
		Add-Finding 'Autoruns' "Scheduled task $($_.TaskPath)$($_.TaskName) [$($_.State)]: $($commands -join ' ; ')"
	}
}

#
# Network listeners owned by something other than a Windows binary.
#
# Binaries inside C:\Windows count only when they aren't validly signed: a
# backdoor renamed and dropped into System32 (netcat as mfc.exe) looks like
# a Windows file by location alone.
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalAddress, LocalPort, OwningProcess -Unique | ForEach-Object {
	$proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
	$path = $proc.Path
	if (-not $path) { return }
	if ($path -notlike "$env:windir\*") {
		Add-Finding 'Network' "Port $($_.LocalPort) is listened on by $($proc.ProcessName) ($path)."
	} elseif ((Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue).Status -ne 'Valid') {
		Add-Finding 'Network' "Port $($_.LocalPort) is listened on by UNSIGNED $($proc.ProcessName) ($path) - likely a backdoor posing as a Windows file."
	}
}

# Running programs that aren't validly signed (backdoors, RATs, miners).
$seenPaths = @{}
foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue)) {
	# Path can be unreadable or vanish when a process exits mid-scan; read it once.
	$procPath = $null
	try { $procPath = $proc.Path } catch { $procPath = $null }
	if (-not $procPath -or $seenPaths.ContainsKey($procPath)) { continue }
	$seenPaths[$procPath] = $true
	if ($procPath -like "$PSHOME\*" -or $procPath -match $scoringPaths -or $procPath -match '(?i)magistrate|aeacus|phocus|sarpedon') { continue }
	$sig = (Get-AuthenticodeSignature -LiteralPath $procPath -ErrorAction SilentlyContinue).Status
	if ($sig -and $sig -ne 'Valid') { Add-Finding 'Processes' "Running unsigned program: $($proc.ProcessName) (PID $($proc.Id)) $procPath [$sig]." }
}

#
# Installed software commonly prohibited on images (hacking, remote access,
# P2P). Presence isn't proof - the README decides - so this only flags.
#
Get-SuspectSoftware | ForEach-Object {
	Add-Finding 'Software' "Installed: $($_.DisplayName) $($_.DisplayVersion) ($($_.Publisher)) - check against the README."
}

#
# Inventory of potentially malicious or unwanted FILES across the system.
# Listed only (nothing is moved or deleted) to state\<run>\SystemAudit\
# suspicious-items.csv - open it in Excel, or filter it in PowerShell:
#   Import-Csv suspicious-items.csv | Where Severity -eq High | Format-Table
#
$items = [System.Collections.Generic.List[object]]::new()
function Get-Sha256Hex {
	# Get-FileHash binds files through provider operations that Windows PowerShell
	# 5.1 treats as ShouldProcess under -WhatIf (hash came back empty in previews).
	# Hashing is read-only, so use .NET directly.
	param([string]$Path)
	$sha = [Security.Cryptography.SHA256]::Create()
	try {
		$stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
		try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') } finally { $stream.Dispose() }
	} catch { return '' } finally { $sha.Dispose() }
}

function Add-Item {
	param([ValidateSet('High', 'Medium', 'Low')][string]$Severity, [string]$Category, $File, [string]$Reason, [string]$Signed = '')
	$hash = ''
	if ($Severity -ne 'Low' -and $File.Length -lt 50MB) { $hash = Get-Sha256Hex -Path $File.FullName }
	$items.Add([pscustomobject]@{
			Severity = $Severity; Category = $Category; Path = $File.FullName; Reason = $Reason; Signed = $Signed
			SizeKB = [math]::Round($File.Length / 1KB, 1); Modified = $File.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); SHA256 = $hash
		})
}

# Look for password assignments in small readable text files. Do not return or
# log the matched text: reports should identify the file, not copy credentials.
# This is a heuristic; hashes, examples and application settings can match too.
function Test-PossiblePlaintextCredential {
	param([AllowEmptyString()][string]$Text)
	if (-not $Text) { return $false }
	$patterns = @(
		'(?im)(?:^|[,{;\s])["'']?(?:password|passwd|passphrase)["'']?\s*[:=]\s*["'']?([^"'',;\s}\r\n<]+)',
		'(?is)<(?:password|passwd|passphrase)\b[^>]*>\s*([^<\s]+)\s*</(?:password|passwd|passphrase)\s*>'
	)
	foreach ($pattern in $patterns) {
		foreach ($match in [regex]::Matches($Text, $pattern)) {
			$value = $match.Groups[1].Value
			if ($value -and $value -notmatch '^\$\{' -and $value -notmatch '^(?i:null|none|false|true|changeme|example|placeholder|redacted|\*+)$') { return $true }
		}
	}
	return $false
}
$toolRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)   # this toolkit (its state\ and Quarantine\)
$toolNames = '(?i)exploit|shellshock|payload|backdoor|keylog|mimikatz|meterpreter|reverse.?shell|rev.?shell|bind.?shell|rootkit|ransom|keygen|hacktool|netcat|(?<![a-z])nc(64)?\.exe$|powersploit|bloodhound|sharphound|lazagne|psexec|crackmapexec|(?<![a-z])hydra(?![a-z])|sqlmap|(?<![a-z])pwn|cheat.?engine|trojan|\brat\.exe$|webshell|(?<![a-z0-9])(c99|r57)(?![a-z0-9])|juicypotato|printspoofer|rubeus|kerbrute|responder|(?<![a-z])tini\.exe$|(?<![a-z])ncat|powercat|nishang|dnscat|chisel|ngrok|(?<![a-z])plink\.exe$|(?<![a-z])socat'
$credNames = '(?i)passw(or)?d|passwd|creds?\b|credential|secret|login|\.kdbx$|id_rsa|\.pem$|\.ppk$|\.key$|wallet'
$execExt = '.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.msi'
$scriptExt = '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf', '.py', '.pyw', '.sh', '.pl', '.rb', '.jar'
$mediaExt = '.mp3', '.mp4', '.wav', '.flac', '.ogg', '.m4a', '.aac', '.wma', '.avi', '.mkv', '.mov', '.wmv', '.m4v', '.mpg', '.mpeg', '.gif'
$archiveExt = '.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.iso', '.cab'
$credentialTextExt = '.txt', '.ini', '.cfg', '.conf', '.config', '.properties', '.xml', '.json'
$skip = '(?i)\\AppData\\(Local\\(Microsoft|Packages|Temp\\(chrome|msedge)|Google|Mozilla|Comms|ConnectedDevicesPlatform|D3DSCache|CrashDumps)|Roaming\\(Microsoft|Mozilla))\\|\\\.(m2|gradle|vscode|nuget|cache)\\|\\(node_modules|site-packages|__pycache__)\\'
# Where planted files live: every profile, Public, ProgramData (non-Microsoft),
# non-standard folders at the drive root, and the Windows temp folder.
$standardRoot = '^(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|PerfLogs|Recovery|\$Recycle\.Bin|System Volume Information|Documents and Settings|CyberPatriot|aeacus|inetpub|\$WinREAgent|OneDriveTemp|Config\.Msi)$'
$scanRoots = @(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'All Users', 'Default User' } | ForEach-Object { $_.FullName }) +
	@(Get-ChildItem -Path $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(Microsoft|Packages|regid\.|USOShared|USOPrivate|ssh|Package Cache|VMware|cypat-agent)' } | ForEach-Object { $_.FullName }) +
	@(Get-ChildItem -Path "$env:SystemDrive\" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $standardRoot } | ForEach-Object { $_.FullName }) +
	@("$env:windir\Temp") + @(Get-ChildItem -Path "$env:SystemDrive\" -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) +
	# Startup/logon scripts and unattended-install files are common places for a
	# plaintext administrator password; list them for review (never altered).
	@("$env:windir\System32\GroupPolicy\Machine\Scripts", "$env:windir\System32\GroupPolicy\User\Scripts", "$env:windir\SYSVOL\domain\scripts",
		"$env:windir\Panther", "$env:windir\System32\Sysprep" | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
$allFiles = foreach ($r in $scanRoots) {
	if (Test-Path -LiteralPath $r -PathType Leaf) { Get-Item -LiteralPath $r -Force -ErrorAction SilentlyContinue }
	else { Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue }
}
$allFiles = @($allFiles)
# Every copy of this toolkit (main.ps1 + lib\Report.psm1) - its scripts,
# run logs and Quarantine\ are not findings.
$toolRoots = @($toolRoot) + @($allFiles | Where-Object { $_.Name -eq 'Report.psm1' -and $_.Directory.Name -eq 'lib' -and (Test-Path -LiteralPath (Join-Path $_.Directory.Parent.FullName 'main.ps1')) } |
		ForEach-Object { $_.Directory.Parent.FullName }) | Select-Object -Unique
$files = @($allFiles | Where-Object {
		$p = $_.FullName
		$p -notmatch $skip -and -not ($toolRoots | Where-Object { $p.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) })
	})

# Keep content scanning bounded. File names and hashes are recorded, but the
# possible secret itself is never copied into the report or log.
$scriptCredentialExt = '.ps1', '.bat', '.cmd', '.vbs'
$scriptCredentialDir = '(?i)\\(GroupPolicy\\(Machine|User)\\Scripts|SYSVOL\\domain\\(scripts|Policies\\[^\\]+\\(Machine|User)\\Scripts)|Panther|Sysprep)\\'
$credentialCandidates = @($files | Where-Object { ($_.Extension.ToLower() -in $credentialTextExt -or ($_.Extension.ToLower() -in $scriptCredentialExt -and $_.FullName -match $scriptCredentialDir)) -and $_.Length -gt 0 -and $_.Length -le 128KB })
$credentialLimit = 20000
if ($credentialCandidates.Count -gt $credentialLimit) { Write-Log -Level Warn "Credential-content scan limited to the first $credentialLimit of $($credentialCandidates.Count) candidate files; inspect remaining files manually." }
foreach ($f in ($credentialCandidates | Select-Object -First $credentialLimit)) {
	try {
		# Get-Content is read-only; suppress inherited WhatIf for PS 5.1 provider calls.
		$text = & { $WhatIfPreference = $false; Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop }
		if (Test-PossiblePlaintextCredential -Text $text) { Add-Item Medium 'Possible plaintext credential' $f 'Text contains a possible password assignment; inspect privately' }
	} catch { Write-Verbose "Could not inspect credential candidates in $($f.FullName)." }
}

foreach ($f in $files) {
	# One unreadable/locked file must not abort the whole scan.
	try {
	$name = $f.Name; $ext = $f.Extension.ToLower()
	if ($name -match '(?i)^(desktop\.ini|thumbs\.db|ntuser\.|usrclass\.dat|pagefile|swapfile|hiberfil|DumpStack)') { continue }
	if ($name -match $toolNames) { Add-Item High 'Hacking tool / exploit' $f 'Name matches a known tool or exploit keyword'; continue }
	if ($name -match '(?i)\.(pdf|docx?|xlsx?|txt|jpe?g|png|mp[34])\.(exe|scr|com|bat|cmd|vbs|js|hta|lnk)$') { Add-Item High 'Disguised executable' $f 'Double extension'; continue }
	if ($ext -in $execExt) {
		$sig = (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status
		if ($sig -ne 'Valid') { Add-Item $(if ($f.FullName -match '(?i)\\(Temp|Downloads|Public|AppData)\\') { 'High' } else { 'Medium' }) 'Unsigned program' $f 'Executable outside Program Files that is not validly signed' "$sig" }
		elseif ($f.FullName -match '(?i)\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Music|Pictures|Videos)\\') { Add-Item Low 'Program in user folder' $f 'Signed executable stored in a user folder' 'Valid' }
		continue
	}
	if ($ext -in $scriptExt) {
		# Scripts inside per-user program installs (AppData) are usually part of the app.
		if ($f.FullName -match '(?i)\\AppData\\') { Add-Item Low 'Script' $f 'Script inside AppData (often part of an installed app)' }
		else { Add-Item Medium 'Script' $f 'Script in a user/shared folder - check what it does' }
		continue
	}
	if ($name -match $credNames) { Add-Item Medium 'Possible credentials' $f 'Name suggests stored passwords/keys'; continue }
	if ($f.Attributes -band [IO.FileAttributes]::Hidden -and $f.FullName -match '(?i)\\Users\\' -and $f.FullName -notmatch '(?i)\\AppData\\' -and
		$name -notmatch '(?i)\.(search-ms|mui|LOG\d?|regtrans-ms|blf|dat|ini|lnk|tmp)$' -and $f.FullName -notmatch '(?i)BitLockerDiscoveryVolumeContents|\\appcompat\\') { Add-Item Medium 'Hidden file' $f 'Hidden file in a user folder'; continue }
	if ($ext -in $mediaExt) {
		# Media in user/Public folders is a scored "prohibited files" item on
		# most images - Medium so it reaches the review report; app assets stay Low.
		$userMedia = $f.FullName -match '(?i)\\Users\\' -and $f.FullName -notmatch '(?i)\\AppData\\'
		Add-Item $(if ($userMedia) { 'Medium' } else { 'Low' }) 'Media' $f 'Media file (prohibited on most images)'; continue
	}
	if ($ext -in $archiveExt) { Add-Item Low 'Archive' $f 'Archive - may contain prohibited files or tools'; continue }
	if (-not $ext -and $f.FullName -match '(?i)\\Users\\' -and $f.FullName -notmatch '(?i)\\AppData\\') { Add-Item Low 'No extension' $f 'Extensionless file in a user folder - often a planted note or password file' }
	} catch { Write-Verbose "Skipped $($f.FullName): $($_.Exception.Message)" }
}
# Alternate data streams hide content behind an innocent file.
foreach ($f in ($files | Where-Object { $_.FullName -match '(?i)\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Pictures|Music|Videos)\\' } | Select-Object -First 3000)) {
	try {
		$streams = @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop | Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier', 'SmartScreen' })
		foreach ($st in $streams) { Add-Item Medium 'Alternate data stream' $f "Hidden stream '$($st.Stream)' ($($st.Length) bytes)" }
	} catch { Write-Verbose "No stream info for $($f.FullName)" }
}
# Binaries planted in the Windows folders after install and not validly
# signed (e.g. a rogue SIP/AMSI DLL in System32).
$installSeconds = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).InstallDate
$installed = if ($installSeconds) { ([datetime]'1970-01-01').AddSeconds($installSeconds).ToLocalTime() } else { $null }
if ($installed) {
	foreach ($dir in "$env:windir\System32", "$env:windir\SysWOW64", "$env:windir\System32\drivers", "$env:windir") {
		Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue |
			# CreationTime too: a copied file keeps its original (old)
			# LastWriteTime but gets a new creation time.
			Where-Object { $_.Extension -in '.exe', '.dll', '.sys', '.scr', '.cpl', '.bat', '.ps1', '.vbs' -and
				($_.LastWriteTime -gt $installed.AddDays(1) -or $_.CreationTime -gt $installed.AddDays(1)) } | ForEach-Object {
				try {
					$sig = (Get-AuthenticodeSignature -LiteralPath $_.FullName -ErrorAction Stop).Status
					if ($sig -ne 'Valid') { Add-Item High 'Planted system file' $_ "Added to $dir after Windows was installed and not validly signed" "$sig" }
				} catch { Write-Verbose "Could not check $($_.FullName)" }
			}
	}
}
# Independent bounded detection blocks; coverage rows have no physical file.
Import-Module (Join-Path $toolRoot 'lib/FileHunt.psm1') -Force
$huntTiming = @()
$huntChecks = [ordered]@{
    'web scripts' = { Get-WebShellReview }
    'IIS config' = { Get-IisConfigReview }
    'OS files' = { Get-OsMasqueradeFileReview }
    'file artifacts' = { Get-FileArtifactReview -Files $files }
    'orphan folders' = { Get-OrphanProgramFolderReview }
}
foreach ($huntName in $huntChecks.Keys) {
    $huntWatch = [Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($row in @(& $huntChecks[$huntName])) {
            if ($row.File -is [IO.FileInfo]) { Add-Item $row.Severity $row.Category $row.File $row.Reason }
            else {
                $items.Add([pscustomobject]@{Severity=$row.Severity; Category=$row.Category; Path=$row.File.FullName; Reason=$row.Reason; Signed=''; SizeKB=''; Modified=''; SHA256=''})
            }
        }
    } catch { Add-Finding 'Audit coverage' "$huntName`: $($_.Exception.Message)" }
    $huntTiming += "$huntName=$([math]::Round($huntWatch.Elapsed.TotalSeconds, 2))s"
}
Write-Log -Level Info ("SystemAudit timing: " + ($huntTiming -join '; '))
# What Defender itself has caught.
foreach ($t in @(Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
	foreach ($res in @($t.Resources)) {
		$items.Add([pscustomobject]@{ Severity = 'High'; Category = 'Defender detection'; Path = "$res"; Reason = "Defender threat ID $($t.ThreatID) at $($t.InitialDetectionTime)"
				Signed = ''; SizeKB = ''; Modified = ''; SHA256 = '' })
	}
}

$auditDir = Join-Path (Get-StateRoot) 'SystemAudit'
New-Item -ItemType Directory -Path $auditDir -Force -WhatIf:$false | Out-Null
$order = @{ High = 0; Medium = 1; Low = 2 }
$sorted = @($items | Sort-Object { $order[$_.Severity] }, Category, Path)
$sorted | Export-Csv -Path (Join-Path $auditDir 'suspicious-items.csv') -NoTypeInformation -WhatIf:$false
foreach ($i in ($sorted | Where-Object Severity -eq 'High')) { Add-Finding 'Files' "$($i.Category): $($i.Path) - $($i.Reason)" }
Write-Log -Level Info ("File inventory: {0} High, {1} Medium, {2} Low - {3}\suspicious-items.csv (nothing was removed)." -f
	@($sorted | Where-Object Severity -eq 'High').Count, @($sorted | Where-Object Severity -eq 'Medium').Count, @($sorted | Where-Object Severity -eq 'Low').Count, $auditDir)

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
	$wdSvc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
	if ($wdSvc -and $wdSvc.Status -ne 'Running') {
		Add-Finding 'Defender' "WinDefend is $($wdSvc.Status) (start type $($wdSvc.StartType)) - Defender is not protecting this machine. Check its Platform folder permissions, a renamed/replaced MsMpEng.exe, tampered service registry values, or a third-party AV; 'sfc /scannow' can repair system files."
	}
	if ($null -ne $wd.LaunchProtected -and $wd.LaunchProtected -ne 3) { Add-Finding 'Defender' "WinDefend LaunchProtected is $($wd.LaunchProtected) (expected 3 = protected process)." }
}

$dir = Join-Path (Get-StateRoot) 'SystemAudit'
New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null
@($findings) |
	Set-Content -Path (Join-Path $dir 'findings.txt') -WhatIf:$false
Write-Log -Level Info "System Audit: $($findings.Count) finding(s), written to $dir\findings.txt."
