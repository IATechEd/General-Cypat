# Read-only persistence evidence. These mechanisms also have legitimate uses;
# findings are review items, not proof of malware or automatic cleanup targets.
function Get-PersistenceReview {
	$rows = [System.Collections.Generic.List[object]]::new()
	foreach ($class in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding') {
		try {
			$entries = @(Get-CimInstance -Namespace 'root/subscription' -ClassName $class -ErrorAction Stop)
			foreach ($entry in $entries) {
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
 foreach ($s in $Services) {
  if (-not ([int]$s.Type -band 0x30)) { continue }
  $line = Expand-PersistencePath "$($s.ImagePath)" $SystemRoot
  $binary = ''; $arguments = ''
  if ($line -match '^"([^"]+)"\s*(.*)$') { $binary = $Matches[1]; $arguments = $Matches[2] }
  elseif ($line -match '^(\S+?\.exe)(?:\s+(.*))?$') { $binary = $Matches[1]; $arguments = $Matches[2] }
  elseif ($line) { New-PersistenceRow "Review service '$($s.PSChildName)' ImagePath privately: executable resolution is ambiguous (unquoted spaces or unsupported syntax)." 'Audit coverage'; continue }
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
Export-ModuleMember -Function Get-ServiceCommandReview, Get-HiddenAccountReview, Get-AccessibilityReview, Get-ComHijackReview, Get-ExtensionDllReview
