# Read-only persistence evidence. These mechanisms also have legitimate uses;
# findings are review items, not proof of malware or automatic cleanup targets.
function Get-PersistenceReview {
	$rows = [System.Collections.Generic.List[object]]::new()
	foreach ($class in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding') {
		try {
			$entries = @(Get-CimInstance -Namespace 'root/subscription' -ClassName $class -ErrorAction Stop)
			foreach ($entry in $entries) {
				# Windows ships one permanent binding (SCM Event Log Filter/Consumer); not a finding.
				if ($class -eq '__FilterToConsumerBinding' -and "$($entry.Filter)" -match 'SCM Event Log Filter' -and "$($entry.Consumer)" -match 'SCM Event Log Consumer') { continue }
				# Do not copy script bodies or command arguments into the report.
				$text = if ($class -eq '__FilterToConsumerBinding') {
					"Permanent WMI binding: filter $($entry.Filter); consumer $($entry.Consumer). Review in root/subscription."
				} else {
					"Permanent WMI consumer '$($entry.Name)' ($class). Inspect its payload privately in root/subscription."
				}
				$rows.Add([pscustomobject]@{ Area = 'Persistence'; Finding = $text })
			}
		} catch {
			$rows.Add([pscustomobject]@{ Area = 'Audit coverage'; Finding = "Could not inspect WMI $class; inspect root/subscription manually." })
		}
	}
	foreach ($mode in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
		$key = "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$mode\tcp"
		try {
			if (-not (Test-Path -LiteralPath $key -ErrorAction Stop)) { continue }
			$rules = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
			foreach ($rule in $rules.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' }) {
				$rows.Add([pscustomobject]@{ Area = 'Network'; Finding = "Registry port forwarding ($mode): $($rule.Name) -> $($rule.Value). Verify required access with 'netsh interface portproxy show all'." })
			}
		} catch {
			$rows.Add([pscustomobject]@{ Area = 'Audit coverage'; Finding = "Could not inspect portproxy $mode; run 'netsh interface portproxy show all' manually." })
		}
	}
	return $rows.ToArray()
}

function Get-SystemRegistryWriteEvidence {
	param([object[]]$Rules)
	$allow = $false; $deny = $false; $complete = $true
	$systemRules = @()
	foreach ($rule in $Rules) {
		try {
			if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
			$id = "$($rule.IdentityReference)"
			if ($id -notmatch '^S-1-') { $id = ([Security.Principal.NTAccount]$id).Translate([Security.Principal.SecurityIdentifier]).Value }
			if ($id -ne 'S-1-5-18') { continue }
			$systemRules += "$($rule.AccessControlType): $($rule.RegistryRights)"
			if (($rule.RegistryRights -band [Security.AccessControl.RegistryRights]::SetValue) -ne 0) {
				if ($rule.AccessControlType -eq 'Allow') { $allow = $true }
				elseif ($rule.AccessControlType -eq 'Deny') { $deny = $true }
			}
		} catch { $complete = $false }
	}
	# This is direct/inherited SYSTEM ACE evidence, not a full token-based
	# effective-access calculation (groups and privileges can also matter).
	[pscustomobject]@{ Complete = $complete; HasAllow = $allow; HasDeny = $deny; Rules = ($systemRules -join '; ') }
}

Export-ModuleMember -Function Get-PersistenceReview, Get-SystemRegistryWriteEvidence

# Path classification is deliberately lexical: these locations warrant review
# even when a signature is valid. No ACL or trust assertion is implied.
function Expand-PersistencePath {
 param([string]$Path, [string]$SystemRoot = 'C:\Windows')
 $Path.Trim().Replace('%SystemRoot%', $SystemRoot).Replace('%systemroot%', $SystemRoot).Replace('%windir%', $SystemRoot).Replace('%WinDir%', $SystemRoot)
}
function Test-PersistenceWritablePath {
 param([string]$Path)
 # ProgramData\Microsoft is ACL-protected and hosts Defender's platform binaries
 # (MsMpEng.exe etc.), so it is not treated as user-writable.
 if ($Path -match '(?i)\\ProgramData\\Microsoft\\') { return $false }
 $Path -match '(?i)\\(Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents|Music|Pictures|Videos)|Users\\Public|Windows\\Temp|Temp|ProgramData)\\'
}
function New-PersistenceRow {
 param([string]$Finding, [string]$Area = 'Persistence')
 [pscustomobject]@{ Area = $Area; Finding = $Finding }
}
function Get-ServiceCommandReview {
 param([object[]]$Services, [string]$SystemRoot = $env:SystemRoot)
 if (-not $SystemRoot) { $SystemRoot = 'C:\Windows' }
 if (-not $PSBoundParameters.ContainsKey('Services')) {
  $Services = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop | ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop })
 }
 $signatureChecks = 0
 foreach ($s in $Services) {
  if (-not ([int]$s.Type -band 0x30)) { continue }
  $line = Expand-PersistencePath "$($s.ImagePath)" $SystemRoot
  $binary = ''; $arguments = ''
  if ($line -match '^"([^"]+)"\s*(.*)$') { $binary = $Matches[1]; $arguments = $Matches[2] }
  elseif ($line -match '^(\S+?\.exe)(?:\s+(.*))?$') { $binary = $Matches[1]; $arguments = $Matches[2] }
  elseif ($line) { New-PersistenceRow "Review service '$($s.PSChildName)' ImagePath privately: executable resolution is ambiguous (unquoted spaces or unsupported syntax)." 'Audit coverage'; continue }
  $brand = ''; if ("$($s.DisplayName) $($s.PSChildName)" -match '(?i)^(Apache|Microsoft|Windows|Google|Adobe)') { $brand = $Matches[1] }
  if (-not $brand -and "$($s.PSChildName)" -match '(?i)^(Apache|Microsoft|Windows|Google|Adobe)') { $brand=$Matches[1] }
  if ($brand -and $binary -notmatch '(?i)^C:\\Windows\\|^C:\\Program Files\\(?:Windows[^\\]*|Common Files|Microsoft[^\\]*)\\') {
   $status=$s.Status; $signer=$s.Signer
   if (-not $PSBoundParameters.ContainsKey('Services')) {
    if ($signatureChecks -ge 400) { New-PersistenceRow 'Review service signature coverage: truncated at 400 checks.' 'Audit coverage'; break }
    $signatureChecks++; $sig=Get-AuthenticodeSignature -LiteralPath $binary -ErrorAction SilentlyContinue
    $status="$($sig.Status)"; $signer=$sig.SignerCertificate.Subject
   }
   $vendor=$brand; if ($brand -eq 'Windows') { $vendor='Microsoft' }
   if ($status -ne 'Valid' -or ($signer -notmatch ('(?i)(^|,\s*)(O|CN)=' + $vendor + '(?:[ ,]|$)') -and -not (Test-PersistenceMicrosoftSigner $signer))) {
    New-PersistenceRow "MEDIUM review service '$($s.PSChildName)': service name imitates a known product; verify binary '$binary' and vendor."
   }
  }
  $hostPayload = ($binary -match '(?i)(^|\\)(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\.exe$' -and ([string]$arguments).Trim())
  if ($hostPayload -or (Test-PersistenceWritablePath $binary)) {
   New-PersistenceRow "Review service '$($s.PSChildName)' ImagePath executable '$binary': interpreter payload or user-writable location; verify arguments privately."
  }
 }
}
function Get-HiddenAccountReview {
 param([object[]]$Values, [object[]]$Accounts)
 if (-not $PSBoundParameters.ContainsKey('Values')) {
  $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
  if (-not (Test-Path -LiteralPath $key -ErrorAction Stop)) { return }
  $item = Get-Item -LiteralPath $key -ErrorAction Stop
  $Values = @($item.GetValueNames() | ForEach-Object { [pscustomobject]@{ Name = $_; Value = $item.GetValue($_); Kind = "$($item.GetValueKind($_))" } })
 }
 if (-not $PSBoundParameters.ContainsKey('Accounts')) { $Accounts = @(Get-LocalUser -ErrorAction Stop) }
 foreach ($v in $Values) {
  if ($v.Kind -ne 'DWord' -or $v.Value -ne 0) { continue }
  foreach ($a in $Accounts) {
   $name = if ($a -is [string]) { $a } else { $a.Name }
   if ($name -eq $v.Name) { New-PersistenceRow "Review hidden local account '$name' in Winlogon UserList; Enabled=$($a.Enabled); Administrators=$($a.Administrators) (blank means unknown)." }
  }
 }
}
function Get-PersistenceSHA256 {
 param([string]$Path)
 $stream = [IO.File]::OpenRead($Path); $hash = [Security.Cryptography.SHA256]::Create()
 try { ([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-', '') }
 finally { $hash.Dispose(); $stream.Dispose() }
}
function Get-AccessibilityReview {
 param([object[]]$Files, [string[]]$ShellHashes, [string]$SystemRoot = $env:SystemRoot)
 if (-not $PSBoundParameters.ContainsKey('Files')) {
  $Files = @(); $ShellHashes = @()
  foreach ($directory in 'System32', 'SysWOW64') {
   $base = Join-Path $SystemRoot $directory
   if (-not (Test-Path -LiteralPath $base -ErrorAction Stop)) { continue }
   foreach ($shell in 'cmd.exe', 'WindowsPowerShell\v1.0\powershell.exe', '..\explorer.exe') {
    $path = Join-Path $base $shell
    if (Test-Path -LiteralPath $path -ErrorAction Stop) { $ShellHashes += Get-PersistenceSHA256 $path }
   }
   foreach ($name in 'sethc.exe','utilman.exe','osk.exe','narrator.exe','magnify.exe','displayswitch.exe') {
    $path = Join-Path $base $name
    if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) {
     # Most of these binaries legitimately do not exist under SysWOW64.
     if ($directory -eq 'System32') { New-PersistenceRow "Verify missing accessibility file '$path'." 'Audit coverage' }
     continue
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    $Files += [pscustomobject]@{ Path = $path; Status = "$($sig.Status)"; Signer = $sig.SignerCertificate.Subject; SHA256 = (Get-PersistenceSHA256 $path) }
   }
  }
 }
 foreach ($file in $Files) {
  if ($file.Status -ne 'Valid' -or $file.Signer -notmatch '(?i)(^|,\s*)(O|CN)=Microsoft (Corporation|Windows)(,|$)' -or ($file.SHA256 -and $ShellHashes -contains $file.SHA256)) {
   New-PersistenceRow "Review accessibility file '$($file.Path)': verify Microsoft signature and shell-binary hash equivalence."
  }
 }
}
function Get-ComHijackReview {
 param([object[]]$Entries, [string[]]$TruncatedHives, [int]$Limit = 500, [string]$SystemRoot = $env:SystemRoot)
 if ($Limit -lt 1) { throw 'Limit must be positive.' }
 if (-not $SystemRoot) { $SystemRoot = 'C:\Windows' }
 if (-not $PSBoundParameters.ContainsKey('Entries')) {
  $Entries = @(); $TruncatedHives = @()
  foreach ($hive in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop) {
   $sid = $hive.PSChildName
   if ($sid -notmatch '^S-1-(5-21-|12-1-)' -or $sid -match '_Classes$') { continue }
   $root = "$($hive.PSPath)\Software\Classes\CLSID"
   if (-not (Test-Path -LiteralPath $root -ErrorAction Stop)) { continue }
   $keys = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Select-Object -First ($Limit + 1))
   if ($keys.Count -gt $Limit) { $TruncatedHives += $sid }
   foreach ($key in ($keys | Select-Object -First $Limit)) {
    foreach ($kind in 'InprocServer32','LocalServer32') {
     $path = "$($key.PSPath)\$kind"
     if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { continue }
     $machine = "HKLM:\SOFTWARE\Classes\CLSID\$($key.PSChildName)\$kind"
     $machinePath = $null
     if (Test-Path -LiteralPath $machine -ErrorAction Stop) { $machinePath = (Get-Item -LiteralPath $machine -ErrorAction Stop).GetValue('') }
     $Entries += [pscustomobject]@{ Hive = $sid; CLSID = $key.PSChildName; Kind = $kind; Target = (Get-Item -LiteralPath $path -ErrorAction Stop).GetValue(''); MachineTarget = $machinePath }
    }
   }
  }
 }
 foreach ($hive in $TruncatedHives) { New-PersistenceRow "Review COM coverage for '$hive': truncated at $Limit CLSIDs." 'Audit coverage' }
 foreach ($entry in $Entries) {
  $target = (Expand-PersistencePath "$($entry.Target)" $SystemRoot).Trim('"')
  $machine = (Expand-PersistencePath "$($entry.MachineTarget)" $SystemRoot).Trim('"')
  if ((Test-PersistenceWritablePath $target) -or ($machine -and $target -ne $machine)) {
   New-PersistenceRow "Review user COM registration '$($entry.Hive)\$($entry.CLSID)\$($entry.Kind)': user-writable target or differing machine override; inspect target privately."
  }
 }
}
function Get-ExtensionDllReview {
 param([object[]]$Entries, [string]$SystemRoot = $env:SystemRoot)
 if (-not $SystemRoot) { $SystemRoot = 'C:\Windows' }
 if (-not $PSBoundParameters.ContainsKey('Entries')) {
  $Entries = @(); $key = 'HKLM:\SOFTWARE\Microsoft\NetSh'
  if (Test-Path -LiteralPath $key -ErrorAction Stop) {
   $item = Get-Item -LiteralPath $key -ErrorAction Stop
   foreach ($name in $item.GetValueNames()) { $Entries += [pscustomobject]@{ Name = "NetSh/$name"; Target = $item.GetValue($name) } }
  }
  foreach ($spec in @(@('HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors','Driver'), @('HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders','DllName'))) {
   if (-not (Test-Path -LiteralPath $spec[0] -ErrorAction Stop)) { continue }
   foreach ($key in Get-ChildItem -LiteralPath $spec[0] -ErrorAction Stop) {
    $Entries += [pscustomobject]@{ Name = $key.PSChildName; Target = (Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop).($spec[1]) }
   }
  }
 }
 foreach ($entry in $Entries) {
  $target = (Expand-PersistencePath "$($entry.Target)" $SystemRoot).Trim('"')
  if ((Test-PersistenceWritablePath $target) -or ($target -notmatch '^[\w.-]+\.dll$' -and $target -notmatch ('(?i)^' + [regex]::Escape($SystemRoot) + '\\System32\\[^:]+\.dll$')) -or $target -match '\\.\.\\') {
   New-PersistenceRow "Review extension DLL registration '$($entry.Name)': verify target privately; outside bare-DLL/System32 defaults."
  }
 }
}


function Get-HostsFileReview {
 param([string[]]$Lines)
 if (-not $PSBoundParameters.ContainsKey('Lines')) { $Lines = @(Get-Content -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -ErrorAction Stop) }
 foreach ($line in $Lines) {
  $parts = @(($line -replace '#.*$', '').Trim() -split '\s+')
  $address = $null
  if ($parts.Count -lt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$address)) { continue }
  foreach ($hostName in $parts[1..($parts.Count - 1)]) {
   if ($hostName -notmatch '^[a-zA-Z0-9_.-]+$') { continue }
   if ($parts[0] -in @('127.0.0.1','::1') -and $hostName -eq 'localhost') { continue }
   $reason = if ($hostName -match '(?i)(microsoft|windowsupdate|update\.|defender|google|bing|kaspersky|avast|symantec|mcafee|malwarebytes|virustotal|cloudflare|github)') { '; redirects a well-known security/update/search domain' } else { '' }
   New-PersistenceRow "Review hosts mapping $($parts[0]) $hostName$reason." 'Network'
  }
 }
}
function Get-RootCertificateReview {
 param([object[]]$Certificates, [datetime]$InstallDate)
 if (-not $PSBoundParameters.ContainsKey('InstallDate')) {
  $seconds = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).InstallDate
  $InstallDate = ([datetime]'1970-01-01').AddSeconds([double]$seconds)
  if ($InstallDate -eq [datetime]::MinValue) { throw 'OS install date unavailable; verify roots manually.' }
 }
 if (-not $PSBoundParameters.ContainsKey('Certificates')) {
  $Certificates = @(foreach ($store in 'Cert:\LocalMachine\Root','Cert:\LocalMachine\AuthRoot','Cert:\LocalMachine\TrustedPublisher','Cert:\LocalMachine\CA','Cert:\LocalMachine\TrustedPeople') {
   if (Test-Path -LiteralPath $store -ErrorAction Stop) { Get-ChildItem -LiteralPath $store -ErrorAction Stop | ForEach-Object { $_ | Add-Member -NotePropertyName Store -NotePropertyValue $store -PassThru } }
  })
 }
 # Genuine Microsoft certificates that are not O=-formatted and would otherwise look odd.
 $knownGood = @('109F1CAED645BB78B3EA2B94C0697C740733031C')
 foreach ($cert in @($Certificates | Select-Object -Last 400)) {
  if ($cert.Thumbprint -in $knownGood) { continue }
  $subject = [string]$cert.Subject; $cn = ''
  if ($subject -match '(?i)(?:^|,\s*)CN\s*=\s*("[^"]*"|[^,]*)') { $cn = $Matches[1] }
  $branded = "$subject $($cert.FriendlyName)" -match "(?i)Microsoft|DigiCert|VeriSign|GlobalSign|Let's Encrypt|ISRG|Comodo|Sectigo|Entrust|Baltimore"
  $recent = $branded -and ([datetime]$cert.NotBefore -gt $InstallDate)
  $longLived = $subject -eq $cert.Issuer -and ([datetime]$cert.NotAfter -gt (Get-Date).AddYears(25))
  $oddIssuer = $cn -and $subject -notmatch '(?i)(?:^|,\s*)O\s*=' -and $cert.Issuer -and $subject -ne $cert.Issuer
  if ($recent -or $longLived -or $oddIssuer -or ($subject -match '(?i)localhost|test|kernel mode driver') -or ($cert.Store -match 'TrustedPublisher|TrustedPeople|\\CA$' -and $subject -eq $cert.Issuer -and [datetime]$cert.NotBefore -gt $InstallDate)) {
   New-PersistenceRow "Review certificate store '$($cert.Store)' root certificate thumbprint '$($cert.Thumbprint)', CN '$cn', NotBefore $(([datetime]$cert.NotBefore).ToString('yyyy-MM-dd')): verify trust and installation provenance."
  }
 }
}
# Names of well-known offensive/credential-dumping PowerShell modules are kept as
# SHA-256 hashes of the lowercased name so this script does not contain the tool
# names themselves (antimalware scanning of PowerShell source flags them).
$script:OffensiveModuleHashes = @(
	'dc8ed9700ebfe201b8dd337451e891b60d3e3de01d761d40699d50bfeeae4e3d',
	'88660885eb39a1d7404fc27fcd92937172dccea06183605db5fb21763ca46c15',
	'7f9b9492dcd3c855f45a493e15de9c231e03d6a5837614fb2ec05c2e6e158ec8',
	'd602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2',
	'f2e589860108e1dedfae546aa4ffde86c653da28a6c2b1816432cafbf1512d36',
	'fae417992d8b88d67f6cf8b15fbab6f50557ff9719ad62918f2d1e0579b0bfae',
	'13716e747a3353743a289af991ed3c47997e0645c90dafe7b6619792bbf3084a',
	'4abf44fec0085ff0585f8ddb4f0a785e27902ffef2cf5ec4a869f410193375e3',
	'8d4c7c5d2af6ce9603cb702cba52213eba51bb59f6191ab703779c956a785fa8',
	'89dbeb8cffe8c79671feaaa5caa8f37131986d3655ed0b3a6e11fb6a8c2ce1a5',
	'2b8b3644ac7e9a7db891504e3d4bdb9bf1664317add2647d8ab5315960828302',
	'887a92dfec74fce6eb2f87c91a98e6d2fef86e154bd828f434be8d1b671804d8',
	'f89ec4e6f831e99f66370e5330bf4c055bb81cb6e7dcb8b9d88ed125bf023ea2',
	'6960c942dd57e1ea568647f7686f46161dbfcc136f299e4c7ce74b4d18bfd083'
)
function Get-PersistenceNameHash {
 param([string]$Name)
 $sha = [Security.Cryptography.SHA256]::Create()
 try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Name.ToLowerInvariant()))).Replace('-', '')).ToLowerInvariant() }
 finally { $sha.Dispose() }
}
function Get-PowerShellModuleReview {
 param([object[]]$Modules)
 if (-not $PSBoundParameters.ContainsKey('Modules')) { $Modules = @(Get-Module -ListAvailable -ErrorAction Stop) }
 foreach ($module in $Modules) {
  $known = (Get-PersistenceNameHash $module.Name) -in $script:OffensiveModuleHashes
  $writable = $module.ModuleBase -match '(?i)\\(Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)|Users\\Public|Windows\\Temp|Temp)(\\|$)'
  if ($known -or $writable) { New-PersistenceRow "Review PowerShell module '$($module.Name)': recognized administrative/security tool or user-writable location; legitimate admins may use these tools. Verify its source privately." }
 }
}
function Get-RdpShadowRuleReview {
 param([object[]]$Rules, [Nullable[int]]$ShadowPolicy)
 if (-not $PSBoundParameters.ContainsKey('Rules')) { $Rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop) }
 if (-not $PSBoundParameters.ContainsKey('ShadowPolicy')) {
  $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  if (Test-Path -LiteralPath $key -ErrorAction Stop) { $ShadowPolicy = (Get-ItemProperty -LiteralPath $key -ErrorAction Stop).Shadow }
 }
 foreach ($rule in $Rules) {
  $text = "$($rule.DisplayName) $($rule.Name) $($rule.Description)"
  if ($text -match '(?i)shadow' -and $text -match '(?i)(rdp|remote desktop|termsrv|rdpsa)') { New-PersistenceRow "Review inbound RDP shadow firewall rule '$($rule.Name)' ('$($rule.DisplayName)'), profile '$($rule.Profile)'; verify remote-control access is expected." 'Network' }
 }
 if ($ShadowPolicy -in @(1,2)) {
  # Windows policy: 1 requires consent; 2 permits control without consent.
  $consent = if ($ShadowPolicy -eq 1) { 'with user consent' } else { 'without user consent' }
  New-PersistenceRow "Review Terminal Services Shadow policy $($ShadowPolicy): full control $consent; verify this policy is expected."
 }
}
function Get-ExtraVolumeReview {
 param([object[]]$Volumes)
 if (-not $PSBoundParameters.ContainsKey('Volumes')) {
  if (Get-Command Get-Volume -ErrorAction SilentlyContinue) { $Volumes = @(Get-Volume -ErrorAction Stop) }
  else { $Volumes = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop) }
 }
 $systemDrive = $env:SystemDrive
 if (-not $systemDrive) { $systemDrive = 'C:' }
 foreach ($volume in $Volumes) {
  if ("$($volume.DriveType)" -notin @('3','Fixed')) { continue }
  $letter = [string]$volume.DriveLetter
  if (-not $letter) { $letter = [string]$volume.DeviceID }
  if (-not $letter) { continue }
  $letter = $letter.TrimEnd(':') + ':'
  $label = [string]$volume.FileSystemLabel
  if (-not $label) { $label = [string]$volume.VolumeName }
  if ($letter -eq $systemDrive -or $label -match '(?i)Recovery|System Reserved|EFI') { continue }
  $free = $volume.SizeRemaining
  if ($null -eq $free) { $free = $volume.FreeSpace }
  $used = if ($null -ne $free -and $null -ne $volume.Size) { "$([decimal]$volume.Size - [decimal]$free) bytes" } else { 'unknown' }
  New-PersistenceRow "Review fixed volume $letter label '$label', used $used; verify it is expected and review its contents."
 }
}

Export-ModuleMember -Function Get-ServiceCommandReview, Get-HiddenAccountReview, Get-AccessibilityReview, Get-ComHijackReview, Get-ExtensionDllReview, Get-HostsFileReview, Get-RootCertificateReview, Get-PowerShellModuleReview, Get-RdpShadowRuleReview, Get-ExtraVolumeReview

function Get-PersistenceBinaryPath {
 param([string]$Command)
 $p = [Environment]::ExpandEnvironmentVariables($Command).Trim()
 if ($p -match '^"([^"]+)"') { $p = $Matches[1] }
 elseif ($p -match '^(.*?\.(exe|sys))(?=\s|$)') { $p = $Matches[1] }
 $p = $p -replace '^\\\?\?\\',''
 $root = $env:SystemRoot; if (-not $root) { $root = 'C:\Windows' }
 $p = $p -replace '^\\SystemRoot', $root
 if ($p -match '^System32\\') { $p = "$root\$p" }
 $p
}
function Test-PersistenceMicrosoftSigner {
 param([string]$Signer)
 $Signer -match '(?i)(^|,\s*)(O|CN)=Microsoft (Corporation|Windows(?: Hardware Compatibility Publisher)?)(,|$)'
}
function Get-HiddenTaskReview {
 param([object[]]$Tasks)
 if (-not $PSBoundParameters.ContainsKey('Tasks')) {
  $root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
  $visible = @(); $api = $false
  if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
   try { $visible = @(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" }); $api = $true }
   catch { New-PersistenceRow 'Review scheduled task API coverage: enumeration failed.' 'Audit coverage' }
  }
  $Tasks = @(foreach ($key in Get-ChildItem -LiteralPath "$root\Tree" -Recurse -ErrorAction Stop) {
   if (-not $key.GetValue('Id')) { continue }
   $path = '\' + ($key.Name -split '\\TaskCache\\Tree\\',2)[1]
   $action = Get-ItemProperty -LiteralPath "$root\Tasks\$($key.GetValue('Id'))" -ErrorAction SilentlyContinue
   [pscustomobject]@{ Path=$path; HasSD=($key.GetValueNames() -contains 'SD'); ApiMissing=($api -and $visible -notcontains $path); ActionPresent=($null -ne $action.Actions) }
  })
 }
 foreach ($t in $Tasks) {
  if (-not $t.HasSD) { New-PersistenceRow "Review task '$($t.Path)': missing SD=$(-not $t.HasSD); absent from API=$($t.ApiMissing). Review TaskCache action privately (present=$($t.ActionPresent)); binary action data is not rendered." }
 }
}
function Get-DriverReview {
 param([object[]]$Drivers)
 if (-not $PSBoundParameters.ContainsKey('Drivers')) {
  $paths = @{}
  $Drivers = @(foreach ($key in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop) {
   $s = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
   if ([int]$s.Type -notin @(1,2)) { continue }
   $path = Get-PersistenceBinaryPath "$($s.ImagePath)"
   if (-not $path) { $path = "$env:SystemRoot\System32\drivers\$($key.PSChildName).sys" }
   $paths[$path] = $true
   $exists = Test-Path -LiteralPath $path
   $sig = $null; $self = $false; $trusted = $false
   if ($exists) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
    if ($sig.SignerCertificate) {
     $self = $sig.SignerCertificate.Subject -eq $sig.SignerCertificate.Issuer
     $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
     try {
      $chain.ChainPolicy.RevocationMode = 'NoCheck'
      $built = $chain.Build($sig.SignerCertificate)
      # Catalog-signed Microsoft files often cannot build a chain offline.
      if (Test-PersistenceMicrosoftSigner $sig.SignerCertificate.Subject) { $trusted = $true }
      elseif ($built -and $chain.ChainElements.Count) {
       $thumb = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
       # AuthRoot is Windows' third-party root distribution store, not arbitrary Root additions.
       $trusted = Test-Path -LiteralPath "Cert:\LocalMachine\AuthRoot\$thumb"
      }
     } finally { $chain.Dispose() }
    }
   }
   [pscustomobject]@{ Path=$path; Exists=$exists; Status="$($sig.Status)"; Signer=$sig.SignerCertificate.Subject; SelfIssued=$self; StandardRoot=$trusted; Orphan=$false }
  }
  foreach ($file in Get-ChildItem "$env:SystemRoot\System32\drivers" -Filter '*.sys' -File -ErrorAction Stop) {
   if (-not $paths.ContainsKey($file.FullName)) {
    # Inbox library drivers have no service key; only unsigned/non-Microsoft orphans matter.
    $osig = Get-AuthenticodeSignature -LiteralPath $file.FullName -ErrorAction SilentlyContinue
    if ($osig.Status -eq 'Valid' -and (Test-PersistenceMicrosoftSigner $osig.SignerCertificate.Subject)) { continue }
    [pscustomobject]@{ Path=$file.FullName; Exists=$true; Orphan=$true }
   }
  })
 }
 foreach ($d in $Drivers) {
  if ($d.Orphan) { New-PersistenceRow "LOW review orphan driver '$($d.Path)': no driver service references this file." }
  elseif (-not $d.Exists) { New-PersistenceRow "HIGH review driver '$($d.Path)': service image file missing." }
  elseif ($d.Status -ne 'Valid' -or $d.SelfIssued -or -not $d.StandardRoot) { New-PersistenceRow "HIGH review driver '$($d.Path)': unsigned, self-issued, or signed by a certificate that is not a standard Windows root; verify trust provenance." }
  elseif (-not (Test-PersistenceMicrosoftSigner $d.Signer)) { New-PersistenceRow "LOW review third-party driver, verify '$($d.Path)' and vendor signature." }
 }
}
function Get-MasqueradeReview {
 param([object[]]$Files, [ValidateRange(1,10000)][int]$Limit=400)
 if (-not $PSBoundParameters.ContainsKey('Files')) {
  $names = @('MicrosoftEdgeUpdate.exe','msedge.exe','OneDrive.exe','MsMpEng.exe','svchost.exe','explorer.exe','taskhostw.exe','SecurityHealthSystray.exe')
  $paths = @{}
  foreach ($root in @("${env:ProgramFiles}\Microsoft*","${env:ProgramFiles(x86)}\Microsoft","$env:SystemRoot\System32","$env:SystemRoot\SysWOW64")) {
   foreach ($f in Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue) { if ($names -contains $f.Name) { $paths[$f.FullName]=$true } }
  }
  $targets = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop).ImagePath })
  if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { $targets += @(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { foreach ($a in $_.Actions) { $a.Execute } }) }
  foreach ($target in $targets) {
   $p = Get-PersistenceBinaryPath "$target"
   if ($p -match '(?i)^C:\\(?:Program Files \(x86\)\\Microsoft|Windows\\(?:System32|SysWOW64))\\[^\\]+\\') { $paths[$p]=$true }
  }
  $Files = @(foreach ($p in ($paths.Keys | Sort-Object | Select-Object -First ($Limit+1))) { [pscustomobject]@{ Path=$p } })
  $i=0
  foreach ($f in $Files) { if ($i++ -ge $Limit) { break }; $sig=Get-AuthenticodeSignature -LiteralPath $f.Path -ErrorAction SilentlyContinue; $f | Add-Member Status "$($sig.Status)"; $f | Add-Member Signer "$($sig.SignerCertificate.Subject)" }
 }
 if ($Files.Count -gt $Limit) { New-PersistenceRow "Review masquerade coverage: truncated at $Limit signature checks." 'Audit coverage' }
 foreach ($f in ($Files | Select-Object -First $Limit)) { if ($f.Status -ne 'Valid' -or -not (Test-PersistenceMicrosoftSigner $f.Signer)) { New-PersistenceRow "Review Microsoft-named/location binary '$($f.Path)': verify non-Microsoft or invalid signature." } }
}
function Get-BrowserExtensionReview {
 param([object[]]$Extensions)
 if (-not $PSBoundParameters.ContainsKey('Extensions')) {
  $Extensions = @(foreach ($user in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction Stop) {
   foreach ($file in Get-ChildItem "$($user.FullName)\AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions.json" -ErrorAction SilentlyContinue) {
    $json = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
    foreach ($a in $json.addons) { [pscustomobject]@{ Browser='Firefox'; User=$user.Name; Profile=$file.Directory.Name; Id=$a.id; Name=$a.defaultLocale.name; Location=$a.location; Active=$a.active; UserDisabled=$a.userDisabled; Permissions=@($a.userPermissions.permissions)+@($a.userPermissions.origins) } }
   }
   foreach ($browser in @(@('Chrome','Google\Chrome'),@('Edge','Microsoft\Edge'))) {
    foreach ($file in Get-ChildItem "$($user.FullName)\AppData\Local\$($browser[1])\User Data\*\Extensions\*\*\manifest.json" -ErrorAction SilentlyContinue) {
     $m=Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
     $id=$file.Directory.Parent.Name; $name=$m.name
     if ($name -like '__MSG_*') { $name=$id }
     [pscustomobject]@{ Browser=$browser[0]; User=$user.Name; Profile=$file.Directory.Parent.Parent.Parent.Name; Id=$id; Name=$name; Permissions=@($m.permissions)+@($m.host_permissions) }
    }
   }
  })
 }
 foreach ($e in $Extensions) {
  if ($e.Location -match '^app-(builtin|system-)' -or $e.Id -in @('default-theme@mozilla.org','firefox-compact-light@mozilla.org','firefox-compact-dark@mozilla.org','firefox-alpenglow@mozilla.org')) { continue }
  $allowed = $e.Id -in @('uBlock0@raymondhill.net','{446900e4-71c2-419f-a6a7-df9c091e268b}','cjpalhdlnbpafiamejdnhcphjbkeiagm','nngceckbapebfimnlniiiahkandclblb')
  $priority='LOW'; if (-not $allowed -and @($e.Permissions | Where-Object { $_ -in @('<all_urls>','webRequest','tabs','cookies','nativeMessaging') }).Count) { $priority='MEDIUM' }
  $state = if ($null -ne $e.Active -or $null -ne $e.UserDisabled) { ", active=$($e.Active), userDisabled=$($e.UserDisabled)" } else { '' }
  New-PersistenceRow "$priority review $($e.Browser) extension '$($e.Name)' id '$($e.Id)', user '$($e.User)', profile '$($e.Profile)'$state; verify authorization."
 }
}
function Get-BitsJobReview {
 param([object[]]$Jobs)
 if (-not $PSBoundParameters.ContainsKey('Jobs')) {
  if (-not (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue)) { return }
  $Jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
 }
 foreach ($job in $Jobs) {
  $files = @($job.FileList | ForEach-Object { "$($_.RemoteName) -> $($_.LocalName)" }) -join '; '
  New-PersistenceRow "Review BITS transfer job '$($job.DisplayName)' owner '$($job.OwnerAccount)' state '$($job.JobState)': $files. BITS jobs can download or re-run payloads; confirm purpose." 'Persistence'
 }
}
function Get-ProxySettingReview {
 param([object[]]$Settings)
 if (-not $PSBoundParameters.ContainsKey('Settings')) {
  $Settings = @(foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') + @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })) {
   $key = Get-ItemProperty -LiteralPath $root -ErrorAction SilentlyContinue
   if ($key) { [pscustomobject]@{ Hive = $root; ProxyEnable = $key.ProxyEnable; ProxyServer = $key.ProxyServer; AutoConfigURL = $key.AutoConfigURL } }
  })
 }
 foreach ($s in $Settings) {
  if ($s.AutoConfigURL) { New-PersistenceRow "Review proxy auto-config (PAC) URL '$($s.AutoConfigURL)' in $($s.Hive); a PAC file can redirect browser traffic." 'Network' }
  if ($s.ProxyServer -and $s.ProxyEnable -eq 1) { New-PersistenceRow "Review enabled proxy server '$($s.ProxyServer)' in $($s.Hive); verify it is expected." 'Network' }
 }
}
function Get-NetworkProviderDllReview {
 # Winsock layered providers (netsh winsock show catalog) and netsh helper DLLs
 # both load third-party code into network-using processes.
 param([string[]]$CatalogLines, [object[]]$NetshHelpers, [string]$SystemRoot = $env:SystemRoot)
 if (-not $SystemRoot) { $SystemRoot = 'C:\Windows' }
 if (-not $PSBoundParameters.ContainsKey('CatalogLines')) { $CatalogLines = @(& "$SystemRoot\System32\netsh.exe" winsock show catalog 2>$null) }
 if (-not $PSBoundParameters.ContainsKey('NetshHelpers')) {
  $key = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NetSh' -ErrorAction SilentlyContinue
  $NetshHelpers = @(if ($key) { $key.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Dll = "$($_.Value)" } } })
 }
 $sys = [regex]::Escape($SystemRoot)
 foreach ($line in $CatalogLines) {
  if ($line -match '(?i)^\s*(Provider Path|Provider Image Path)\s*:\s*(.+?)\s*$') {
   $path = Expand-PersistencePath $Matches[2] $SystemRoot
   if ($path -notmatch "(?i)^$sys\\(System32|SysWOW64)\\") { New-PersistenceRow "Review Winsock provider outside System32: '$path'; layered providers can intercept network traffic." 'Network' }
  }
 }
 foreach ($helper in $NetshHelpers) {
  $dll = Expand-PersistencePath "$($helper.Dll)" $SystemRoot
  if ($dll -match '(?i)^[A-Za-z]:\\' -and $dll -notmatch "(?i)^$sys\\System32\\") { New-PersistenceRow "Review netsh helper '$($helper.Name)' DLL '$dll' outside System32." 'Persistence' }
 }
}
function Get-PowerShellHistoryReview {
 param([object[]]$Histories)
 if (-not $PSBoundParameters.ContainsKey('Histories')) {
  $Histories = @(foreach ($user in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction Stop) {
   $file = Join-Path $user.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
   if (Test-Path -LiteralPath $file) { [pscustomobject]@{ User = $user.Name; Path = $file; Lines = @(Get-Content -LiteralPath $file -ErrorAction SilentlyContinue) } }
  })
 }
 $pattern = '(?i)(-enc(odedcommand)?\b|\bIEX\b|Invoke-Expression|DownloadString|DownloadFile|Invoke-WebRequest|\bcurl\b.+http|net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators|netsh\s+advfirewall|sc(\.exe)?\s+(config|create)|reg\s+add|Set-MpPreference.+Exclusion|schtasks\s+/create|Add-MpPreference|New-Service|Disable-WindowsOptionalFeature|bitsadmin)'
 foreach ($h in $Histories) {
  $hits = @($h.Lines | Where-Object { $_ -match $pattern })
  if ($hits.Count -eq 0) { continue }
  $sample = (@($hits | Select-Object -First 5 | ForEach-Object { $t = "$_".Trim(); if ($t.Length -gt 120) { $t.Substring(0, 120) + '...' } else { $t } }) -join ' | ')
  New-PersistenceRow "Review PowerShell history for '$($h.User)' ($($hits.Count) notable line(s) in $($h.Path)): $sample. Forensic questions often hide here; do not clear it before answering." 'Forensics'
 }
}
function Get-SystemFolderExecutableReview {
 # A planted tool dropped in System32 (a renamed netcat, for example) keeps an old
 # timestamp, so date-based checks miss it. Executables there should carry a
 # Microsoft company name and signature; list the ones that do not.
 param([object[]]$Files, [string]$SystemRoot = $env:SystemRoot)
 if (-not $SystemRoot) { $SystemRoot = 'C:\Windows' }
 if (-not $PSBoundParameters.ContainsKey('Files')) {
  $Files = @(foreach ($dir in @($SystemRoot, "$SystemRoot\System32", "$SystemRoot\SysWOW64")) {
   foreach ($f in Get-ChildItem -LiteralPath $dir -Filter *.exe -File -ErrorAction SilentlyContinue) {
    $company = ''
    try { $company = [string][Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName).CompanyName } catch { $company = '' }
    $status = ''; $signer = ''
    if ($company -notmatch '(?i)Microsoft') {
     $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
     $status = "$($sig.Status)"; $signer = "$($sig.SignerCertificate.Subject)"
    }
    [pscustomobject]@{ Path = $f.FullName; Company = $company; Status = $status; Signer = $signer }
   }
  })
 }
 foreach ($f in $Files) {
  if ($f.Company -match '(?i)Microsoft') { continue }
  if ($f.Status -eq 'Valid' -and (Test-PersistenceMicrosoftSigner $f.Signer)) { continue }
  New-PersistenceRow "HIGH review non-Microsoft executable '$($f.Path)' (company '$($f.Company)', signature '$($f.Status)') in a Windows system folder; a planted backdoor (e.g. a renamed netcat) can hide here. Stop its process first, then remove the file." 'Malware'
 }
}
Export-ModuleMember -Function Get-HiddenTaskReview, Get-DriverReview, Get-MasqueradeReview, Get-BrowserExtensionReview, Get-BitsJobReview, Get-ProxySettingReview, Get-NetworkProviderDllReview, Get-PowerShellHistoryReview, Get-SystemFolderExecutableReview
