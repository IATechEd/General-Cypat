[CmdletBinding(SupportsShouldProcess)]
param()

# Configuration hardening for the server roles competition images ship: web
# (IIS/Apache/PHP), FTP, file sharing, SSH, Remote Desktop, DNS, DHCP and
# databases, plus browser security review. Server checks are gated by installed roles.
#
# - Every check is written to state\<run>\ServiceConfig\service-review.csv
#   (and the review report), insecure or not.
# - Fixes are grouped per service and ASKED first: a scenario can depend on
#   a setting, so nothing here is automatic.
# - Nothing is stopped, disabled or uninstalled. Config files are backed up
#   to state\<run>\ServiceConfig\backup\ before an edit, and validated with
#   the program's own syntax check where one exists (rolled back on failure).

Write-Log -Level Info 'Service config: checking installed server roles.'
$outDir = Join-Path (Get-StateRoot) 'ServiceConfig'
$backupDir = Join-Path $outDir 'backup'
$rows = [System.Collections.Generic.List[object]]::new()

function Add-Check {
	# Records one setting; returns $true when it's insecure.
	param([string]$Service, [string]$Setting, $Current, [string]$Recommended, [bool]$Insecure, [ValidateSet('Fix', 'Report')][string]$Action = 'Fix', [string]$Note = '')
	$rows.Add([pscustomobject]@{
			Service = $Service; Setting = $Setting; Current = "$Current"; Recommended = $Recommended
			Status = $(if ($Insecure) { 'Insecure' } else { 'OK' }); Action = $(if ($Insecure) { $Action } else { '' }); Note = $Note
		})
	if ($Insecure) { Write-Log -Level Warn "[$Service] $Setting is '$Current' (recommended: $Recommended)$(if ($Action -eq 'Report') { ' - review by hand' })" }
	return $Insecure
}

# Unknown settings are review findings, never implicit passes or fix requests.
function Add-ServiceReview {
	param([string]$Service, [string]$Setting, [string]$Current, [string]$Recommended, [string]$Note)
	$rows.Add([pscustomobject]@{
		Service = $Service; Setting = $Setting; Current = $Current; Recommended = $Recommended
		Status = 'Review'; Action = 'Report'; Note = $Note
	})
	Write-Log -Level Warn "[$Service] $Setting - manual review required."
}

function Invoke-FileZillaReview {
	param([object[]]$Services)
	foreach ($svc in $Services) {
		# Do not infer active server settings from client/GUI XML, an old backup,
		# a default path, or a password/hash merely being present on disk.
		$context = "Service: $($svc.Name). Confirm the installed version and connect to this server instance; configuration paths and schemas differ by release. Preserve README-required FTP access."
		Add-ServiceReview 'FileZilla Server' "AutoBan ($($svc.Name))" 'not determined' 'review failed-login protection' "$context Current releases: Server > Configure > Protocol settings > Autoban; inspect login delay and ban duration (zero duration applies no ban). Legacy releases: Edit > Settings > Autoban; inspect Enable automatic bans, attempt threshold and ban duration. Choose values compatible with legitimate clients/shared IPs; no changes made. Reference: https://filezillapro.com/docs/server/advanced-options/autoban-filezilla-server/"
		Add-ServiceReview 'FileZilla Server' "Administration authentication ($($svc.Name))" 'not determined' 'strong admin authentication; restrict administration exposure' "$context Current releases: Server > Configure > Administration > Connection; review the administration password and local/additional listeners, then Connection security for TLS/certificate settings. Legacy releases: Edit > Settings > Admin Interface settings; review admin password, bindings and allowed IPs. A saved GUI connection password does not prove server authentication. Verify authenticated access without recording secrets; retain a working admin session and required remote administration before approved changes. Reference: https://filezillapro.com/docs/server/advanced-options/configure-administration-interface-server/"
	}
}

function Invoke-RdpGroupReview {
	$note = 'Direct group membership only; Administrators, nested groups and logon rights can also affect RDP access. Verify the scenario and effective access manually.'
	try {
		$group = Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction Stop
		if (-not $group) { throw 'Built-in group unavailable.' }
		$members = @(Get-LocalGroupMember -Group $group.Name -ErrorAction Stop)
		if (@($members | Where-Object { -not $_.SID.Value }).Count) { throw 'Member SID unavailable.' }
		$current = if ($members.Count) { (@($members | ForEach-Object { "$($_.Name) [$($_.SID.Value)]" }) -join ', ') } else { 'no direct members found' }
		Add-ServiceReview 'Remote Desktop' 'Remote Desktop Users members' $current 'verify authorized RDP access' $note
	} catch {
		Add-ServiceReview 'Remote Desktop' 'Remote Desktop Users members' 'not determined' 'verify authorized RDP access' "$note Group or member enumeration failed; coverage is incomplete."
	}
}

function Get-FirefoxPolicyChange {
	param([AllowNull()]$Existing, [bool]$AllowUpdates = $true)
	if ($null -ne $Existing -and [string]::IsNullOrWhiteSpace($Existing)) { throw 'Empty policy file; review manually.' }
	$doc = if ($null -eq $Existing) { [pscustomobject]@{} } else { ConvertFrom-Json -InputObject $Existing -ErrorAction Stop }
	if ($doc -isnot [pscustomobject]) { throw 'Policy root must be an object.' }
	foreach ($name in 'policies') {
		if (-not $doc.PSObject.Properties[$name]) { $doc | Add-Member NoteProperty $name ([pscustomobject]@{}) }
		if ($doc.$name -isnot [pscustomobject]) { throw 'Policies must be an object.' }
	}
	$p = $doc.policies
	if (-not $p.PSObject.Properties['PopupBlocking']) { $p | Add-Member NoteProperty PopupBlocking ([pscustomobject]@{}) }
	if ($p.PopupBlocking -isnot [pscustomobject]) { throw 'PopupBlocking must be an object.' }
	$changes = @()
	if ($p.HttpsOnlyMode -cne 'enabled' -and $p.HttpsOnlyMode -cne 'force_enabled') { $p | Add-Member NoteProperty HttpsOnlyMode 'enabled' -Force; $changes += 'HTTPS-only mode on' }
	if ($p.PopupBlocking.Default -isnot [bool] -or $p.PopupBlocking.Default -ne $true) { $p.PopupBlocking | Add-Member NoteProperty Default $true -Force; $changes += 'pop-up blocking on' }
	if ($AllowUpdates -and ($p.AppAutoUpdate -isnot [bool] -or $p.AppAutoUpdate -ne $true)) { $p | Add-Member NoteProperty AppAutoUpdate $true -Force; $changes += 'automatic updates on' }
	[pscustomobject]@{ Document = $doc; Changes = @($changes) }
}

function Set-FirefoxPolicy {
	[CmdletBinding(SupportsShouldProcess)]
	param([string]$Path, [bool]$AllowUpdates)
	if (-not $PSCmdlet.ShouldProcess($Path, 'Merge Firefox policies') -or (Test-DryRun)) { return }
	$existing = $null
	$present = Test-Path -LiteralPath $Path -ErrorAction Stop
	if ($present) { $existing = [IO.File]::ReadAllText($Path); if ([string]::IsNullOrWhiteSpace($existing)) { throw 'Empty policy file; review manually.' } }
	$plan = Get-FirefoxPolicyChange -Existing $existing -AllowUpdates $AllowUpdates
	if (-not $plan.Changes.Count) { return }
	# Serialize before backup or mutation; refuse excessive nesting rather than lose data.
	$json = $plan.Document | ConvertTo-Json -Depth 20 -WarningAction Stop
	New-Item -ItemType Directory -Path $backupDir -Force -ErrorAction Stop | Out-Null
	$backup = Join-Path $backupDir (($Path -replace '[:\\/ ]+', '_').Trim('_'))
	if ($present) { Copy-Item -LiteralPath $Path -Destination $backup -ErrorAction Stop }
	else { [IO.File]::WriteAllText(($backup + '.absent'), 'absent', [Text.UTF8Encoding]::new($false)) }
	New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force -ErrorAction Stop | Out-Null
	[IO.File]::WriteAllText($Path, $json, [Text.UTF8Encoding]::new($false))
}

function Invoke-FirefoxReview {
	param([string[]]$InstallDirs = @("$env:ProgramFiles\Mozilla Firefox", "${env:ProgramFiles(x86)}\Mozilla Firefox"))
	$fixes = @(); $unknown = $false
	$note = 'Stored policy file values only. Review each required profile and about:policies for effective policies, errors and exceptions. Running Firefox is not stopped or restarted.'
	foreach ($dir in @($InstallDirs | Select-Object -Unique)) {
		try {
			if (-not (Test-Path -LiteralPath "$dir/firefox.exe" -ErrorAction Stop)) { continue }
			$path = "$dir/distribution/policies.json"
			$text = $null; $current = [pscustomobject]@{}
			if (Test-Path -LiteralPath $path -ErrorAction Stop) {
				$text = [IO.File]::ReadAllText($path)
				if ([string]::IsNullOrWhiteSpace($text)) { throw 'Empty policy file.' }
				$current = (ConvertFrom-Json -InputObject $text -ErrorAction Stop).policies
			}
			$allowUpdates = -not $Scenario.NoUpdates
			if (-not $allowUpdates) { Write-Log -Level Info '[Firefox] Automatic update changes skipped: scenario forbids updates.' }
			$plan = Get-FirefoxPolicyChange -Existing $text -AllowUpdates $allowUpdates
			foreach ($setting in @(
				@{ Name='HTTPS-only mode'; Value=$current.HttpsOnlyMode; On=($current.HttpsOnlyMode -cin @('enabled','force_enabled')) },
				@{ Name='Pop-up blocking'; Value=$current.PopupBlocking.Default; On=($current.PopupBlocking.Default -is [bool] -and $current.PopupBlocking.Default) },
				@{ Name='Application updates'; Value=$current.AppAutoUpdate; On=($current.AppAutoUpdate -is [bool] -and $current.AppAutoUpdate) }
			)) {
				$status = if ($null -eq $setting.Value) { 'not set' } elseif ($setting.On) { 'enabled' } else { 'disabled' }
				if ($setting.Name -eq 'Application updates' -and -not $allowUpdates) { Add-ServiceReview 'Firefox' "$($setting.Name) ($dir)" $status 'scenario forbids update changes' $note }
				else { $null = Add-Check 'Firefox' "$($setting.Name) ($dir)" $status 'enabled' (-not $setting.On) 'Fix' $note }
			}
			if ($plan.Changes.Count) { $fixes += @{ Label=($plan.Changes -join '; '); Args=@{ Path=$path; AllowUpdates=$allowUpdates }; Action={ param($a) Set-FirefoxPolicy @a } } }
		} catch { $unknown = $true; Write-Log -Level Warn '[Firefox] Policy or installation unreadable/invalid; no fix queued for this location.' }
	}
	if ($unknown) { foreach ($setting in 'HTTPS-only mode','Pop-up blocking','Application updates') { Add-ServiceReview 'Firefox' $setting 'not determined' 'manual review' "$note Coverage is incomplete: installation or policy unreadable/invalid." } }
	if ($fixes.Count) { Invoke-ServiceFixes 'Firefox' $fixes }
}

function Get-ChromeHttpsPolicySnapshot {
	# Explicit registry views avoid depending on the bitness of PowerShell.
	# HKCU is the executing account only (possibly an elevated alternate user).
	param([Microsoft.Win32.RegistryHive]$Hive, [Microsoft.Win32.RegistryView]$View)
	$base = $null; $key = $null; $app = $null; $allow = $null
	$result = [pscustomobject]@{
		Source = "$Hive/$View"; Evidence = $false; State = 'absent'; Values = @{}; Allowlist = 'absent'
	}
	try {
		$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
		$app = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe', $false)
		$result.Evidence = $null -ne $app
		$key = $base.OpenSubKey('SOFTWARE\Policies\Google\Chrome', $false)
		if ($null -ne $key) {
			$result.Evidence = $true; $result.State = 'read'
			foreach ($name in 'HttpsOnlyMode', 'HttpsUpgradesEnabled') {
				if ($name -in $key.GetValueNames()) {
					$result.Values[$name] = @{ Kind = $key.GetValueKind($name).ToString(); Value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
				}
			}
			$allow = $key.OpenSubKey('HttpAllowlist', $false)
			if ($null -ne $allow) { $result.Allowlist = "present ($(@($allow.GetValueNames()).Count) stored entries; contents not evaluated)" }
			elseif ('HttpAllowlist' -in $key.GetValueNames()) { $result.Allowlist = 'unexpected value at policy root; verify policy format' }
		}
	} catch {
		# Do not include exception text: only scope and availability are needed.
		$result.State = 'unreadable'; $result.Allowlist = 'not determined'
	} finally {
		foreach ($handle in @($allow, $app, $key, $base)) { if ($null -ne $handle) { $handle.Dispose() } }
	}
	return $result
}

function Invoke-ChromeHttpsReview {
	$snapshots = @(foreach ($hive in 'LocalMachine', 'CurrentUser') {
		foreach ($view in 'Registry64', 'Registry32') { Get-ChromeHttpsPolicySnapshot -Hive $hive -View $view }
	})
	$installed = @(@("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") |
		Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }).Count -gt 0
	if (-not $installed -and @($snapshots | Where-Object { $_.Evidence -or $_.State -eq 'unreadable' }).Count -eq 0) { return }
	$note = 'Stored mandatory registry evidence only; not an effective-state verdict. In each required Chrome profile, check chrome://version, reload chrome://policy and inspect policy status, source, scope, precedence and errors. Check Settings > Privacy and security > Security > Always use secure connections (wording varies), plus HTTP exceptions/HttpAllowlist. HKCU covers only the executing account; other users, profiles, recommended and cloud policies are not inspected. Absent/unsupported policy does not establish the user setting or version default. Preserve README-required HTTP sites. No changes made. Reference: https://chromeenterprise.google/policies/#HttpsOnlyMode'
	foreach ($snapshot in $snapshots) {
		foreach ($name in 'HttpsOnlyMode', 'HttpsUpgradesEnabled') {
			$current = if ($snapshot.State -eq 'unreadable') { 'not determined (registry unreadable)' } else { 'not configured in this scope/view' }
			if ($snapshot.State -eq 'read' -and $snapshot.Values.ContainsKey($name)) {
				$entry = $snapshot.Values[$name]
				# Display only known primitive policy values, never arbitrary data.
				$current = 'unrecognized value or registry type; inspect chrome://policy'
				if ($name -eq 'HttpsOnlyMode' -and $entry.Kind -eq 'String' -and $entry.Value -cin @('allowed', 'disallowed', 'force_enabled', 'force_balanced_enabled')) {
					$current = "$($entry.Value) (stored REG_SZ; version support unverified)"
				} elseif ($name -eq 'HttpsUpgradesEnabled' -and $entry.Kind -eq 'DWord' -and $entry.Value -in 0, 1) {
					$current = "$($entry.Value) (stored REG_DWORD; automatic upgrades are distinct from HTTPS-only enforcement)"
				}
			}
			Add-ServiceReview 'Chrome' "$name ($($snapshot.Source))" $current 'verify effective HTTPS protection and scenario exceptions' $note
		}
		Add-ServiceReview 'Chrome' "HttpAllowlist ($($snapshot.Source))" $snapshot.Allowlist 'review required HTTP exceptions' $note
	}
}

function Backup-ConfigFile {
	param([string]$Path)
	if (Test-DryRun) { return }
	New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
	$name = ($Path -replace '[:\\/ ]+', '_').Trim('_')
	Copy-Item -LiteralPath $Path -Destination (Join-Path $backupDir $name) -Force
}

function Test-DhcpServerNameProtectionNeeded {
    param($Setting)
    return ($null -ne $Setting -and $Setting.NameProtection -eq $false)
}

function Invoke-ServiceFixes {
	# One prompt per service listing every change; each change runs on its own
	# so one failure doesn't block the rest.
	param([string]$Service, [object[]]$Fixes)
	$Fixes = @($Fixes | Where-Object { $_ })
	if ($Fixes.Count -eq 0 -or (Test-DryRun) -or (Test-Unattended)) { return }
	$labels = ($Fixes | ForEach-Object { $_.Label }) -join '; '
	if (-not (Confirm-Action "Harden $Service ($($Fixes.Count) change(s)): $labels")) { return }
	foreach ($fix in $Fixes) {
		if (-not $PSCmdlet.ShouldProcess($Service, $fix.Label)) { continue }
		if (Test-DryRun) { continue }
		# Values travel in .Args (not closures): a closure can't see this
		# script's helper functions.
		try { & $fix.Action $fix.Args; Write-Log -Level Info "[$Service] $($fix.Label) - done." }
		catch { Write-Log -Level Warn "[$Service] $($fix.Label) failed: $($_.Exception.Message)" }
	}
}

#
# Plain-text config helpers (sshd_config, php.ini, my.ini, httpd.conf).
#
function Get-ConfigValue {
	# INI sections and SSH Match blocks have different scopes. SSH uses the
	# first global value; INI settings use the last value in the named section.
	param([string[]]$Lines, [string]$Key, [string]$Section, [string]$StopAt)
	$value = $null
	$inSection = -not $Section
	foreach ($l in $Lines) {
		if ($StopAt -and $l -match $StopAt) { break }
		if ($Section -and $l -match '^\s*\[([^]]+)\]\s*(?:[;#].*)?$') { $inSection = $Matches[1] -ieq $Section; continue }
		if ($inSection -and $l -match "^\s*$([regex]::Escape($Key))\s*(=|\s)\s*(.*?)\s*$") {
			$value = $Matches[2].Trim('"')
			if ($StopAt) { break }
		}
	}
	return $value
}

function Set-ConfigValue {
	# Sets Key to Value: replaces the active line, else the first commented
	# one, else inserts it (before -InsertBefore's first match, or right after
	# -Section's header, or at the end). Returns the new line array.
	param([string[]]$Lines, [string]$Key, [string]$Value, [string]$Separator = ' ', [string]$Section, [string]$InsertBefore)
	$k = [regex]::Escape($Key)
	$newLine = "$Key$Separator$Value"
	$list = [System.Collections.Generic.List[string]]::new([string[]]$Lines)
	$active = -1; $commented = -1; $start = 0; $end = $list.Count; $sectionFound = -not $Section
	if ($Section) {
		$headers = @($list | Where-Object { $_ -match '^\s*\[([^]]+)\]\s*(?:[;#].*)?$' -and $Matches[1] -ieq $Section })
		if ($headers.Count -gt 1) { throw "Multiple [$Section] sections found; review configuration manually." }
		for ($i = 0; $i -lt $list.Count; $i++) {
			if ($list[$i] -match '^\s*\[([^]]+)\]\s*(?:[;#].*)?$') {
				if ($sectionFound) { $end = $i; break }
				if ($Matches[1] -ieq $Section) { $start = $i + 1; $sectionFound = $true }
			}
		}
		if (-not $sectionFound) { $list.Add("[$Section]"); $list.Add($newLine); return , $list.ToArray() }
	}
	if ($InsertBefore) { for ($i = $start; $i -lt $end; $i++) { if ($list[$i] -match $InsertBefore) { $end = $i; break } } }
	for ($i = $start; $i -lt $end; $i++) {
		if ($list[$i] -match "^\s*$k\s*(=|\s)") { $active = $i; if ($InsertBefore) { break } }
		elseif ($commented -lt 0 -and $list[$i] -match "^\s*[#;]\s*$k\s*(=|\s)") { $commented = $i }
	}
	if ($active -ge 0) { $list[$active] = $newLine; return , $list.ToArray() }
	if ($commented -ge 0 -and -not $InsertBefore) { $list[$commented] = $newLine; return , $list.ToArray() }
	$at = $end
	$list.Insert($at, $newLine)
	return , $list.ToArray()
}

function ConvertTo-NoIndexes {
	# Apache rejects mixing relative (+x/-x) and absolute options on one line,
	# so: relative style -> make it -Indexes; absolute style -> drop the word
	# (Options None if nothing is left).
	param([string]$Line)
	if ($Line -notmatch '^(\s*Options)\s+(.*?)\s*$') { return $Line }
	$indent = $Matches[1]; $opts = @($Matches[2] -split '\s+' | Where-Object { $_ })
	if (@($opts | Where-Object { $_ -match '^[+-]' }).Count -gt 0) {
		$opts = @($opts | ForEach-Object { if ($_ -match '^[+-]?Indexes$') { '-Indexes' } else { $_ } })
	} else {
		$opts = @($opts | Where-Object { $_ -ne 'Indexes' })
		if ($opts.Count -eq 0) { $opts = @('None') }
	}
	return "$indent $($opts -join ' ')"
}

function Write-ConfigFile {
	param([string]$Path, [string[]]$Lines)
	# No BOM: OpenSSH and Apache choke on one.
	[IO.File]::WriteAllLines($Path, $Lines, [Text.UTF8Encoding]::new($false))
}

function Test-ServiceInstalled { param([string]$Name) return [bool](Get-Service -Name $Name -ErrorAction SilentlyContinue) }

function Restart-ServiceIfRunning {
	# A service can hang in STOP_PENDING. Do not terminate its process;
	# leave it for review if a normal bounded stop does not complete.
	param([string]$Name)
	$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
	if (-not $svc -or $svc.Status -ne 'Running') { return }
	if (-not (Stop-ServiceBounded -Name $Name -Seconds 60)) { throw "$Name did not stop normally; review its status before applying the change" }
	Start-Service -Name $Name -ErrorAction Stop
	Write-Log -Level Info "Restarted $Name to apply changes."
}

function Invoke-NativeWithTimeout {
	# Runs a console tool with a time limit (management tools can block when
	# the service they talk to is broken).
	param([string]$FilePath, [string]$Arguments, [int]$Seconds = 60)
	$p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -PassThru -WindowStyle Hidden
	if (-not $p.WaitForExit($Seconds * 1000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; throw "$FilePath $Arguments timed out after ${Seconds}s" }
	if ($p.ExitCode -ne 0) { throw "$FilePath $Arguments exited $($p.ExitCode)" }
}

$roleServices = @()   # role services found - offered restart-on-failure at the end

#
# IIS web server
#
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
if ((Test-ServiceInstalled 'W3SVC') -and (Test-Path $appcmd)) {
	$roleServices += 'W3SVC', 'WAS'
	$fixes = @()
	$sites = @(& $appcmd list site /text:name 2>$null | Where-Object { $_ })
	$serverLevel = { param($section) (& $appcmd list config /section:$section 2>$null) -join "`n" }
	foreach ($site in $sites) {
		$cfg = (& $appcmd list config "$site/" /section:directoryBrowse 2>$null) -join "`n"
		if (Add-Check 'IIS' "Directory browsing ($site)" $(if ($cfg -match 'enabled="true"') { 'on' } else { 'off' }) 'off' ($cfg -match 'enabled="true"')) {
			$fixes += @{ Label = "directory browsing off for '$site'"; Args = @{ Site = $site }; Action = { param($a) & $appcmd set config "$($a.Site)/" /section:directoryBrowse /enabled:false /commit:apphost | Out-Null } }
		}
		$auth = (& $appcmd list config "$site/" /section:anonymousAuthentication 2>$null) -join "`n"
		$null = Add-Check 'IIS' "Anonymous authentication ($site)" $(if ($auth -match 'enabled="true"') { 'on' } else { 'off' }) 'per README (public sites need it)' ($auth -match 'enabled="true"') 'Report'
	}
	$errors = & $serverLevel 'httpErrors'
	$mode = if ($errors -match 'errorMode="(\w+)"') { $Matches[1] } else { 'DetailedLocalOnly' }
	if (Add-Check 'IIS' 'Error pages' $mode 'DetailedLocalOnly or Custom' ($mode -eq 'Detailed')) {
		$fixes += @{ Label = 'detailed errors only shown locally'; Action = { & $appcmd set config /section:httpErrors /errorMode:DetailedLocalOnly /commit:apphost | Out-Null } }
	}
	$protocol = & $serverLevel 'httpProtocol'
	if (Add-Check 'IIS' 'X-Powered-By header' $(if ($protocol -match 'X-Powered-By') { 'sent' } else { 'not sent' }) 'not sent' ($protocol -match 'X-Powered-By')) {
		$fixes += @{ Label = 'remove X-Powered-By header'; Action = { & $appcmd set config /section:httpProtocol "/-customHeaders.[name='X-Powered-By']" /commit:apphost | Out-Null } }
	}
	$filtering = & $serverLevel 'requestFiltering'
	if (Add-Check 'IIS' 'Server version header' $(if ($filtering -match 'removeServerHeader="true"') { 'removed' } else { 'sent' }) 'removed (IIS 10+)' ($filtering -notmatch 'removeServerHeader="true"')) {
		$fixes += @{ Label = 'remove Server header'; Action = { & $appcmd set config /section:requestFiltering /removeServerHeader:true /commit:apphost | Out-Null } }
	}
	$logging = & $serverLevel 'httpLogging'
	if (Add-Check 'IIS' 'HTTP logging' $(if ($logging -match 'dontLog="true"') { 'off' } else { 'on' }) 'on' ($logging -match 'dontLog="true"')) {
		$fixes += @{ Label = 'HTTP logging on'; Action = { & $appcmd set config /section:httpLogging /dontLog:false /commit:apphost | Out-Null } }
	}
	$modules = (& $appcmd list module 2>$null) -join "`n"
	$null = Add-Check 'IIS' 'WebDAV module' $(if ($modules -match 'WebDAV') { 'installed' } else { 'absent' }) 'absent unless the README needs it' ($modules -match 'WebDAV') 'Report'
	Invoke-ServiceFixes 'IIS' $fixes
}

#
# IIS FTP
#
$appHostConfig = "$env:windir\System32\inetsrv\config\applicationHost.config"
if ((Test-ServiceInstalled 'FTPSVC') -and (Test-Path $appHostConfig)) {
	$roleServices += 'FTPSVC'
	$fixes = @()
	try { [xml]$apphost = Get-Content -LiteralPath $appHostConfig -Raw } catch { $apphost = $null }
	$ftpSites = @(if ($apphost) { $apphost.configuration.'system.applicationHost'.sites.site | Where-Object { $_.bindings.binding | Where-Object { $_.protocol -eq 'ftp' } } })
	foreach ($site in $ftpSites) {
		$sec = $site.ftpServer.security
		$anon = $sec.authentication.anonymousAuthentication.enabled -eq 'true'
		if (Add-Check 'FTP' "Anonymous logon ($($site.name))" $(if ($anon) { 'allowed' } else { 'blocked' }) 'blocked' $anon) {
			$fixes += @{ Label = "anonymous FTP off for '$($site.name)'"; Args = @{ Site = $site.name }; Action = { param($a) & $appcmd set site "$($a.Site)" -ftpServer.security.authentication.anonymousAuthentication.enabled:false | Out-Null } }
		}
		$ssl = "$($sec.ssl.controlChannelPolicy)"
		$null = Add-Check 'FTP' "SSL on control channel ($($site.name))" $(if ($ssl) { $ssl } else { 'SslAllow (default)' }) 'SslRequire (needs a certificate)' ($ssl -ne 'SslRequire') 'Report' 'Requiring SSL without a bound certificate breaks FTP - set it in IIS Manager > FTP SSL Settings.'
	}
	Invoke-ServiceFixes 'IIS FTP' $fixes
}

#
# SMB file sharing
#
if ((Get-Service -Name LanmanServer -ErrorAction SilentlyContinue).Status -eq 'Running') {
	$fixes = @()
	$smb = try { Get-SmbServerConfiguration -ErrorAction Stop } catch { $null }
	if ($smb) {
		$settings = @()
		if (Add-Check 'SMB' 'SMBv1 server' $smb.EnableSMB1Protocol $false $smb.EnableSMB1Protocol) { $settings += 'EnableSMB1Protocol' }
		if (Add-Check 'SMB' 'Require signing' $smb.RequireSecuritySignature $true (-not $smb.RequireSecuritySignature)) { $settings += 'RequireSecuritySignature' }
		if (Add-Check 'SMB' 'Encrypt data' $smb.EncryptData 'True (SMB 3 clients only)' (-not $smb.EncryptData)) { $settings += 'EncryptData' }
		if (Add-Check 'SMB' 'Reject unencrypted access' $smb.RejectUnencryptedAccess $true (-not $smb.RejectUnencryptedAccess)) { $settings += 'RejectUnencryptedAccess' }
		if ($settings) {
			$fixes += @{ Label = "server settings ($($settings -join ', '))"; Action = {
					Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EncryptData $true -RejectUnencryptedAccess $true -Force -ErrorAction Stop } }
		}
	}
	# Minimum SMB dialect (newer builds only). SMB 3.1.1 is dialect code 785; 0 means
	# "not set". Raising the floor cuts off SMB 2.x/3.0 clients, so it is its own
	# confirmation rather than part of the bundle above.
	$dialectFixes = @()
	if ($smb -and $smb.PSObject.Properties['Smb2DialectMin']) {
		$dialectNames = @{ 0 = 'not set'; 514 = 'SMB 2.0.2'; 528 = 'SMB 2.1'; 768 = 'SMB 3.0'; 770 = 'SMB 3.0.2'; 785 = 'SMB 3.1.1' }
		$dialectNow = [int]$smb.Smb2DialectMin
		$dialectLabel = if ($dialectNames.ContainsKey($dialectNow)) { $dialectNames[$dialectNow] } else { "dialect $dialectNow" }
		if (Add-Check 'SMB' 'Minimum SMB dialect' $dialectLabel 'SMB 3.1.1 (older SMB 2/3.0 clients stop working)' ($dialectNow -lt 785)) {
			$dialectFixes += @{ Label = 'minimum SMB dialect 3.1.1'; Action = { Set-SmbServerConfiguration -Smb2DialectMin SMB311 -Force -ErrorAction Stop } }
		}
	}
	# Shares open to Everyone/Guests/Anonymous for writing -> read only.
	$defaultShare = '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|NETLOGON|SYSVOL)$'
	$extraShares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $defaultShare })
	foreach ($share in $extraShares) {
		$open = @(Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue |
				Where-Object { $_.AccessControlType -eq 'Allow' -and $_.AccountName -match '(?i)Everyone|Guest|ANONYMOUS' -and $_.AccessRight -in 'Full', 'Change' })
		$null = Add-Check 'SMB' "Share '$($share.Name)' ($($share.Path))" 'exists' 'only shares the README needs' $true 'Report'
		foreach ($ace in $open) {
			if (Add-Check 'SMB' "Share '$($share.Name)' access for $($ace.AccountName)" $ace.AccessRight 'Read' $true) {
				$fixes += @{ Label = "'$($share.Name)': $($ace.AccountName) -> Read"; Args = @{ Share = $share.Name; Account = $ace.AccountName }; Action = {
						param($a)
						Revoke-SmbShareAccess -Name $a.Share -AccountName $a.Account -Force -ErrorAction Stop | Out-Null
						Grant-SmbShareAccess -Name $a.Share -AccountName $a.Account -AccessRight Read -Force -ErrorAction Stop | Out-Null } }
			}
		}
	}
	Invoke-ServiceFixes 'SMB file sharing' $fixes
	# Non-default shares (hidden "Name$" shares included) can be unshared. Each
	# share gets its OWN prompt, so approving the hardening batch above (or
	# one unwanted share) can never unshare the share the README requires.
	# Unsharing leaves the folder and its files alone; the definition and
	# access list are saved first so the share can be recreated.
	foreach ($share in $extraShares) {
		if (-not ($share.Name -replace '\$$', '')) { continue }
		if ($share.Special) { continue }
		if ((Test-DryRun) -or (Test-Unattended)) { continue }
		if (-not (Confirm-Action "Unshare '$($share.Name)' ($($share.Path); files kept, definition saved) - answer n if the README says this share must stay")) { continue }
		if (-not $PSCmdlet.ShouldProcess($share.Name, 'Remove SMB share')) { continue }
		try {
			$def = Get-SmbShare -Name $share.Name -ErrorAction Stop
			$acl = @(Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue | Select-Object AccountName, AccessControlType, AccessRight)
			$dir = Join-Path $outDir 'shares'
			New-Item -ItemType Directory -Path $dir -Force | Out-Null
			$file = Join-Path $dir (($share.Name -replace '[^A-Za-z0-9_-]', '_') + '.json')
			[pscustomobject]@{ Name = $def.Name; Path = $def.Path; Description = $def.Description; Access = $acl } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $file -Encoding UTF8
			Remove-SmbShare -Name $share.Name -Force -ErrorAction Stop
			Write-Log -Level Info "[SMB] unshared '$($share.Name)' (definition saved to $file)."
		} catch { Write-Log -Level Warn "[SMB] unshare '$($share.Name)' failed: $($_.Exception.Message)" }
	}
	Invoke-ServiceFixes 'SMB minimum protocol' $dialectFixes
}

#
# OpenSSH server
#
$sshdConfig = "$env:ProgramData\ssh\sshd_config"
if ((Test-ServiceInstalled 'sshd') -and (Test-Path $sshdConfig)) {
	$roleServices += 'sshd'
	$lines = [IO.File]::ReadAllLines($sshdConfig)
	$want = [ordered]@{ PermitEmptyPasswords = 'no'; IgnoreRhosts = 'yes'; HostbasedAuthentication = 'no'; X11Forwarding = 'no'
		PermitUserEnvironment = 'no'; MaxAuthTries = '4'; LoginGraceTime = '60'; LogLevel = 'VERBOSE' }
	$change = [ordered]@{}
	foreach ($k in $want.Keys) {
		$v = Get-ConfigValue $lines $k -StopAt '^\s*Match\s'
		if (Add-Check 'OpenSSH' $k $(if ($null -ne $v) { $v } else { '(default)' }) $want[$k] ($v -ne $want[$k])) { $change[$k] = $want[$k] }
	}
	foreach ($k in 'PasswordAuthentication', 'PubkeyAuthentication', 'Port', 'AllowUsers', 'DenyUsers', 'AllowGroups') {
		$v = Get-ConfigValue $lines $k -StopAt '^\s*Match\s'
		$null = Add-Check 'OpenSSH' $k $(if ($null -ne $v) { $v } else { '(default)' }) 'per README' $false 'Report' 'Scenario-specific - set from the README.'
	}
	$fixes = @()
	if ($change.Count) {
		$fixes += @{ Label = "sshd_config: $(($change.Keys | ForEach-Object { "$_ $($change[$_])" }) -join ', ')"; Action = {
				Backup-ConfigFile $sshdConfig
				$new = [IO.File]::ReadAllLines($sshdConfig)
				# Global directives must come before any Match block.
				foreach ($k in $change.Keys) { $new = Set-ConfigValue $new $k $change[$k] ' ' -InsertBefore '^\s*Match\s' }
				Write-ConfigFile $sshdConfig $new
				$sshdExe = "$env:windir\System32\OpenSSH\sshd.exe"
				if (Test-Path $sshdExe) {
					& $sshdExe -t 2>&1 | Out-Null
					if ($LASTEXITCODE -ne 0) { Copy-Item -LiteralPath (Join-Path $backupDir (($sshdConfig -replace '[:\\/ ]+', '_').Trim('_'))) -Destination $sshdConfig -Force; throw 'sshd -t rejected the new config - original restored' }
				}
				Restart-ServiceIfRunning 'sshd' } }
	}
	Invoke-ServiceFixes 'OpenSSH' $fixes
}

#
# Remote Desktop (when it's on, or required by the scenario)
#
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
# Also review when RDP is required but not enabled yet (the Services category turns it on).
if ($Scenario.RdpRequired -or (Get-ItemProperty -Path $ts -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0) {
	$rdpTcp = "$ts\WinStations\RDP-Tcp"
	$p = Get-ItemProperty -Path $rdpTcp -ErrorAction SilentlyContinue
	$want = [ordered]@{ UserAuthentication = 1; SecurityLayer = 2; MinEncryptionLevel = 3 }
	$labels = @{ UserAuthentication = 'Network Level Authentication'; SecurityLayer = 'TLS security layer'; MinEncryptionLevel = 'High encryption' }
	$fixes = @()
	foreach ($k in $want.Keys) {
		if (Add-Check 'Remote Desktop' $labels[$k] $p.$k $want[$k] ($p.$k -ne $want[$k])) {
			$fixes += @{ Label = "$($labels[$k]) on"; Args = @{ Name = $k; Value = $want[$k] }; Action = { param($a) Set-RegistryValue -Path $rdpTcp -Name $a.Name -Type DWord -Value $a.Value -SnapshotDir $outDir } }
		}
	}
	$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
	$restricted = (Get-ItemProperty -Path $lsa -ErrorAction SilentlyContinue).DisableRestrictedAdmin
	if (Add-Check 'Remote Desktop' 'Restricted Admin mode' $restricted '0 (enabled)' ($null -eq $restricted -or $restricted -ne 0)) {
		$fixes += @{ Label = 'Restricted Admin for RDP on (credentials are not sent to the server; administrators connect with /restrictedAdmin)'; Action = {
			Set-RegistryValue -Path $lsa -Name DisableRestrictedAdmin -Type DWord -Value 0 -SnapshotDir $outDir | Out-Null
			$actual = (Get-ItemProperty -Path $lsa -ErrorAction Stop).DisableRestrictedAdmin
			if ($null -eq $actual -or $actual -ne 0) { throw 'Restricted Admin verification failed.' }
		} }
	}
	Invoke-RdpGroupReview
	Invoke-ServiceFixes 'Remote Desktop' $fixes
}

#
# DNS Server
#
if ((Test-ServiceInstalled 'DNS') -and (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) {
	$roleServices += 'DNS'
	$fixes = @()
	$dnsParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
	$plugin = (Get-ItemProperty -Path $dnsParams -Name ServerLevelPluginDll -ErrorAction SilentlyContinue).ServerLevelPluginDll
	if (Add-Check 'DNS' 'ServerLevelPluginDll' $(if ($plugin) { $plugin } else { 'none' }) 'none (a plugin DLL runs as SYSTEM - classic persistence)' ([bool]$plugin)) {
		$fixes += @{ Label = "remove plugin DLL registration ($plugin)"; Action = { Remove-RegistryValue -Path $dnsParams -Name ServerLevelPluginDll -SnapshotDir $outDir | Out-Null; Restart-ServiceIfRunning 'DNS' } }
	}
	$versionQuery = (Get-ItemProperty -Path $dnsParams -Name EnableVersionQuery -ErrorAction SilentlyContinue).EnableVersionQuery
	if (Add-Check 'DNS' 'Version query' $(if ($null -eq $versionQuery) { 'default (answered)' } else { $versionQuery }) '0 (disabled)' ($versionQuery -ne 0)) {
		$fixes += @{ Label = 'version query off'; Action = {
				# Registry first (applies at the next DNS start), then the live
				# setting - retried, since DNS may still be starting (exit 21).
				Set-RegistryValue -Path $dnsParams -Name EnableVersionQuery -Type DWord -Value 0 -SnapshotDir $outDir
				$ok = $false
				for ($try = 1; $try -le 3 -and -not $ok; $try++) { try { Invoke-NativeWithTimeout 'dnscmd.exe' '/config /EnableVersionQuery 0' 60; $ok = $true } catch { Start-Sleep -Seconds 10 } }
				if (-not $ok) { Write-Log -Level Warn '[DNS] version query set in the registry; it applies when DNS next restarts.' } } }
	}
	# The DNS management interface can be broken (e.g. by a malicious plugin
	# DLL); its cmdlets then throw even with SilentlyContinue. Record that and
	# carry on so the other checks and fixes still run.
	$zones = @(try { Get-DnsServerZone -ErrorAction Stop } catch { $null = Add-Check 'DNS' 'Zone list' "unavailable: $($_.Exception.Message)" 'readable' $true 'Report' 'DNS management (RPC) is failing - re-run ServiceConfig after removing any plugin DLL / restarting DNS.' })
	foreach ($zone in @($zones | Where-Object { $_ -and -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' })) {
		$z = $zone.ZoneName
		if (Add-Check 'DNS' "Zone transfers ($z)" $zone.SecureSecondaries 'NoTransfer or TransferToZoneNameServer' ($zone.SecureSecondaries -eq 'TransferAnyServer')) {
			$fixes += @{ Label = "no zone transfers for $z"; Args = @{ Zone = $z }; Action = { param($a) Set-DnsServerPrimaryZone -Name $a.Zone -SecureSecondaries NoTransfer -ErrorAction Stop } }
		}
		if ($zone.DynamicUpdate -eq 'NonsecureAndSecure') {
			if ($zone.IsDsIntegrated) {
				$null = Add-Check 'DNS' "Dynamic updates ($z)" $zone.DynamicUpdate 'Secure' $true
				$fixes += @{ Label = "secure-only updates for $z"; Args = @{ Zone = $z }; Action = { param($a) Set-DnsServerPrimaryZone -Name $a.Zone -DynamicUpdate Secure -ErrorAction Stop } }
			} else {
				$null = Add-Check 'DNS' "Dynamic updates ($z)" $zone.DynamicUpdate 'None (file-backed zones cannot be Secure)' $true 'Report'
			}
		}
	}
	$scav = try { Get-DnsServerScavenging -ErrorAction Stop } catch { $null }
	if ($scav -and (Add-Check 'DNS' 'Stale record scavenging' $scav.ScavengingState 'True' (-not $scav.ScavengingState))) {
		$fixes += @{ Label = 'scavenging on'; Action = { Set-DnsServerScavenging -ScavengingState $true -ApplyOnAllZones -ErrorAction Stop } }
	}
	Invoke-ServiceFixes 'DNS Server' $fixes
}

# DNS recursion has a separate confirmation because it can break client lookups.
if (Test-ServiceInstalled 'DNS') {
	if (Get-Command Get-DnsServerRecursion -ErrorAction SilentlyContinue) {
		try {
			$rec = Get-DnsServerRecursion -ErrorAction Stop
			if ($null -eq $rec.Enable) { throw 'Recursion state unavailable.' }
			if (Add-Check 'DNS' 'Recursion' $rec.Enable 'False' ([bool]$rec.Enable)) {
				Invoke-ServiceFixes 'DNS recursion' @(@{ Label = 'recursion off (clients relying on this server to resolve external names stop resolving)'; Action = {
					$before = Get-DnsServerRecursion -ErrorAction Stop
					if ($null -eq $before.Enable) { throw 'Recursion state unavailable.' }
					if (-not $before.Enable) { return }
					$backup = Join-Path $outDir ('dns-recursion-' + [guid]::NewGuid().ToString() + '.clixml')
					$before | Export-Clixml -LiteralPath $backup -ErrorAction Stop
					Set-DnsServerRecursion -Enable $false -ErrorAction Stop
					$after = Get-DnsServerRecursion -ErrorAction Stop
					if ($null -eq $after.Enable -or $after.Enable) { throw 'DNS recursion verification failed.' }
				} })
			}
		} catch { Write-Log -Level Warn "DNS recursion unavailable: $($_.Exception.Message)" }
	} else { Write-Log -Level Warn 'DNS recursion: Get-DnsServerRecursion unavailable; review manually.' }
}

#
# DHCP Server
#
if ((Test-ServiceInstalled 'DHCPServer') -and (Get-Command Get-DhcpServerAuditLog -ErrorAction SilentlyContinue)) {
	$roleServices += 'DHCPServer'
	$fixes = @()
	$audit = try { Get-DhcpServerAuditLog -ErrorAction Stop } catch { $null = Add-Check 'DHCP' 'Server settings' "unavailable: $($_.Exception.Message)" 'readable' $true 'Report'; $null }
	if ($audit -and (Add-Check 'DHCP' 'Audit logging' $audit.Enable 'True' (-not $audit.Enable))) {
		$fixes += @{ Label = 'audit logging on'; Action = { Set-DhcpServerAuditLog -Enable $true -ErrorAction Stop } }
	}
	$setting = try { Get-DhcpServerSetting -ErrorAction Stop } catch { $null }
	if ($setting) {
		if (Add-Check 'DHCP' 'Conflict detection attempts' $setting.ConflictDetectionAttempts '1-2' ($setting.ConflictDetectionAttempts -lt 1)) {
			$fixes += @{ Label = 'conflict detection 2 attempts'; Action = { Set-DhcpServerSetting -ConflictDetectionAttempts 2 -ErrorAction Stop } }
		}
		$null = Add-Check 'DHCP' 'Authorized in AD' $setting.IsAuthorized 'True (domain only)' ($setting.IsDomainJoined -and -not $setting.IsAuthorized) 'Report' 'Authorize in the DHCP console (needs domain admin).'
	}

    $serverDns = try { Get-DhcpServerv4DnsSetting -ErrorAction Stop } catch { $null }
    if ($serverDns -and (Test-DhcpServerNameProtectionNeeded $serverDns)) {
        $null = Add-Check 'DHCP' 'server-level name protection' $serverDns.NameProtection 'True' $true
        if (Test-DryRun) { Write-Host 'What if: Enable DHCP server-level name protection' }
        $fixes += @{ Label='server-level name protection'; Action={
            $before = Get-DhcpServerv4DnsSetting -ErrorAction Stop
            if (-not (Test-DhcpServerNameProtectionNeeded $before)) { return }
            $dir = Join-Path (Get-StateRoot) 'ServiceConfig'
            New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
            $before | Export-Clixml (Join-Path $dir ("dhcp-dns-$([guid]::NewGuid()).xml")) -ErrorAction Stop
            Set-DhcpServerv4DnsSetting -NameProtection $true -ErrorAction Stop
            if ((Get-DhcpServerv4DnsSetting -ErrorAction Stop).NameProtection -ne $true) { throw 'DHCP name protection verification failed' }
        } }
    }
	foreach ($scope in @(try { Get-DhcpServerv4Scope -ErrorAction Stop } catch { $null })) {
		if (-not $scope) { continue }
		$dns = try { Get-DhcpServerv4DnsSetting -ScopeId $scope.ScopeId -ErrorAction Stop } catch { $null }
		if ($dns -and (Add-Check 'DHCP' "Name protection (scope $($scope.ScopeId))" $dns.NameProtection 'True' (-not $dns.NameProtection))) {
			$fixes += @{ Label = "name protection for scope $($scope.ScopeId)"; Args = @{ Id = $scope.ScopeId }; Action = { param($a) Set-DhcpServerv4DnsSetting -ScopeId $a.Id -NameProtection $true -ErrorAction Stop } }
		}
	}
	Invoke-ServiceFixes 'DHCP Server' $fixes
}

#
# MySQL / MariaDB
#
foreach ($db in @(Get-ServiceInventory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(mysql|mariadb)' -or $_.PathName -match '(?i)mysqld' })) {
	$roleServices += $db.Name
	$ini = if ($db.PathName -match '(?i)--defaults-file="?([^"]+?\.(ini|cnf))"?') { $Matches[1] } else {
		@("$env:ProgramData\MySQL\MySQL Server *\my.ini", "$env:SystemDrive\xampp\mysql\bin\my.ini", "$env:ProgramFiles\MariaDB*\data\my.ini") |
			ForEach-Object { Get-Item -Path $_ -ErrorAction SilentlyContinue } | Select-Object -First 1 -ExpandProperty FullName }
	if (-not $ini -or -not (Test-Path -LiteralPath $ini)) { $null = Add-Check 'MySQL' "Config for $($db.Name)" 'not found' 'my.ini reviewed' $true 'Report'; continue }
	$lines = [IO.File]::ReadAllLines($ini)
	$li = Get-ConfigValue $lines 'local_infile' -Section 'mysqld'; if ($null -eq $li) { $li = Get-ConfigValue $lines 'local-infile' -Section 'mysqld' }
	$fixes = @()
	if (Add-Check 'MySQL' "local_infile ($ini)" $(if ($null -ne $li) { $li } else { '(default)' }) '0' ("$li" -notin '0', 'OFF', 'off')) {
		$fixes += @{ Label = 'local_infile=0 (restarts the service)'; Args = @{ Path = $ini; Svc = $db.Name }; Action = {
				param($a)
				Backup-ConfigFile $a.Path
				Write-ConfigFile $a.Path (Set-ConfigValue ([IO.File]::ReadAllLines($a.Path)) 'local_infile' '0' '=' -Section 'mysqld')
				Restart-ServiceIfRunning $a.Svc } }
	}
	$tls = Get-ConfigValue $lines 'require_secure_transport' -Section 'mysqld'
	$null = Add-Check 'MySQL' 'require_secure_transport' $(if ($tls) { $tls } else { '(default OFF)' }) 'ON if clients support TLS' ("$tls" -notin 'ON', '1') 'Report'
	$bind = Get-ConfigValue $lines 'bind-address' -Section 'mysqld'
	$null = Add-Check 'MySQL' 'bind-address' $(if ($bind) { $bind } else { '(all interfaces)' }) '127.0.0.1 unless remote clients need it' (-not $bind -or $bind -in '0.0.0.0', '*') 'Report'
	Invoke-ServiceFixes "MySQL ($($db.Name))" $fixes
}

#
# PHP
#
$phpInis = @(@("$env:SystemDrive\PHP\php.ini", "$env:SystemDrive\xampp\php\php.ini", "$env:SystemDrive\tools\php*\php.ini", "$env:ProgramFiles\PHP*\php.ini", "$env:ProgramFiles\PHP\*\php.ini", "${env:ProgramFiles(x86)}\PHP*\php.ini") |
		ForEach-Object { Get-Item -Path $_ -ErrorAction SilentlyContinue } | Select-Object -ExpandProperty FullName -Unique)
foreach ($ini in $phpInis) {
	$lines = [IO.File]::ReadAllLines($ini)
	$want = [ordered]@{ expose_php = 'Off'; display_errors = 'Off'; display_startup_errors = 'Off'; log_errors = 'On'; allow_url_include = 'Off'; 'session.cookie_httponly' = '1' }
	$change = [ordered]@{}
	foreach ($k in $want.Keys) {
		$v = Get-ConfigValue $lines $k
		if (Add-Check 'PHP' "$k ($ini)" $(if ($null -ne $v) { $v } else { '(default)' }) $want[$k] ("$v" -ne $want[$k])) { $change[$k] = $want[$k] }
	}
	$dangerous = 'exec', 'shell_exec', 'system', 'passthru', 'popen', 'proc_open', 'pcntl_exec'
	$disabled = @((Get-ConfigValue $lines 'disable_functions') -split '\s*,\s*' | Where-Object { $_ })
	$missing = @($dangerous | Where-Object { $_ -notin $disabled })
	if (Add-Check 'PHP' "disable_functions ($ini)" ($disabled -join ',') "includes $($dangerous -join ',')" ($missing.Count -gt 0)) {
		$change['disable_functions'] = (@($disabled) + $missing | Select-Object -Unique) -join ','
	}
	if ($change.Count) {
		Invoke-ServiceFixes "PHP ($ini)" @(@{ Label = "$(($change.Keys | ForEach-Object { "$_=$($change[$_])" }) -join ', ') (restart the web server afterwards)"
				Args = @{ Path = $ini; Change = $change }; Action = {
					param($a)
					Backup-ConfigFile $a.Path
					$new = [IO.File]::ReadAllLines($a.Path)
					foreach ($k in $a.Change.Keys) { $new = Set-ConfigValue $new $k $a.Change[$k] ' = ' -Section 'PHP' }
					Write-ConfigFile $a.Path $new } })
	}
}

#
# Apache httpd
#
$apacheConfs = @(@(Get-ServiceInventory -ErrorAction SilentlyContinue | Where-Object { $_.PathName -match '(?i)httpd\.exe' } | ForEach-Object {
			$exe = if ($_.PathName -match '^"([^"]+)"') { $Matches[1] } else { ($_.PathName -split ' ')[0] }
			Join-Path (Split-Path -Parent (Split-Path -Parent $exe)) 'conf\httpd.conf' }) +
	@("$env:SystemDrive\Apache24\conf\httpd.conf", "$env:SystemDrive\xampp\apache\conf\httpd.conf") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
foreach ($conf in $apacheConfs) {
	$lines = [IO.File]::ReadAllLines($conf)
	$want = [ordered]@{ ServerTokens = 'Prod'; ServerSignature = 'Off'; TraceEnable = 'Off' }
	$change = [ordered]@{}
	foreach ($k in $want.Keys) {
		$v = Get-ConfigValue $lines $k
		if (Add-Check 'Apache' "$k ($conf)" $(if ($null -ne $v) { $v } else { '(default)' }) $want[$k] ("$v" -ne $want[$k])) { $change[$k] = $want[$k] }
	}
	$indexes = @($lines | Where-Object { $_ -match '^\s*Options\s.*(?<![-\w])Indexes' })
	if (@($lines | Where-Object { $_ -match '^\s*Options\s.*\bAll\b' }).Count -gt 0) {
		$null = Add-Check 'Apache' "Options All ($conf)" 'All (includes Indexes, ExecCGI, Includes)' 'list only the options the site needs' $true 'Report'
	}
	$listing = Add-Check 'Apache' "Directory listing ($conf)" $(if ($indexes) { 'Options Indexes' } else { 'off' }) 'no Indexes' ($indexes.Count -gt 0)
	if ($change.Count -or $listing) {
		$exe = Join-Path (Split-Path -Parent (Split-Path -Parent $conf)) 'bin\httpd.exe'
		$label = @($change.Keys | ForEach-Object { "$_ $($change[$_])" }) + @(if ($listing) { 'directory listing off' })
		Invoke-ServiceFixes "Apache ($conf)" @(@{ Label = ($label -join ', '); Args = @{ Path = $conf; Change = $change; Exe = $exe }; Action = {
					param($a)
					Backup-ConfigFile $a.Path
					$new = [IO.File]::ReadAllLines($a.Path)
					foreach ($k in $a.Change.Keys) { $new = Set-ConfigValue $new $k $a.Change[$k] ' ' }
					$new = @($new | ForEach-Object { if ($_ -match '^\s*Options\s') { ConvertTo-NoIndexes $_ } else { $_ } })
					Write-ConfigFile $a.Path $new
					if (Test-Path $a.Exe) {
						& $a.Exe -t -f $a.Path 2>&1 | Out-Null
						if ($LASTEXITCODE -ne 0) { Copy-Item -LiteralPath (Join-Path $backupDir (($a.Path -replace '[:\\/ ]+', '_').Trim('_'))) -Destination $a.Path -Force; throw 'httpd -t rejected the new config - original restored' }
					}
					Get-ServiceInventory | Where-Object { $_.PathName -match [regex]::Escape($a.Exe) } | ForEach-Object { Restart-ServiceIfRunning $_.Name } } })
	}
}

#
# Report only: servers whose settings live in their own consoles.
#
$consoleOnly = @{
	'MailEnable'       = '(?i)mailenable|^ME[A-Z]{3,4}$'
	'hMailServer'      = '(?i)hmailserver'
	'Microsoft SQL Server' = '(?i)^MSSQL'
	'Tomcat'           = '(?i)tomcat'
}
$allServices = @(Get-Service -ErrorAction SilentlyContinue)
$fileZillaServices = @($allServices | Where-Object { $_.Name -match '(?i)filezilla.*server' -or $_.DisplayName -match '(?i)filezilla.*server' })
if ($fileZillaServices.Count -gt 0) {
	$roleServices += $fileZillaServices.Name
	Invoke-FileZillaReview -Services $fileZillaServices
}
Invoke-ChromeHttpsReview
Invoke-FirefoxReview
foreach ($label in $consoleOnly.Keys) {
	$found = @($allServices | Where-Object { $_.Name -match $consoleOnly[$label] -or $_.DisplayName -match $consoleOnly[$label] })
	if ($found) {
		$roleServices += $found.Name
		$null = Add-Check $label 'Installed' (($found | ForEach-Object { $_.Name }) -join ', ') 'review its own security settings (TLS, anonymous users, logging)' $true 'Report' 'Configured in its own admin console - check the README for what it must allow.'
	}
}

#
# Restart-on-failure for critical and server-role services (scored as
# "<service> restarts upon failure" on some images; harmless otherwise).
#
$recoveryFor = @(@($Scenario.CriticalServices) + $roleServices | Where-Object { $_ -and $_ -ne 'CSSClient' -and (Test-ServiceInstalled $_) } | Select-Object -Unique)
$noRestart = @(foreach ($name in $recoveryFor) {
		$q = (sc.exe qfailure $name 2>$null) -join "`n"
		if ($q -notmatch 'RESTART') { $null = Add-Check 'Service recovery' $name 'no restart on failure' 'restart after 1 min' $true; $name }
	})
if ($noRestart) {
	Invoke-ServiceFixes 'service recovery' @(@{ Label = "restart on failure for $($noRestart -join ', ')"; Action = {
				foreach ($n in $noRestart) { sc.exe failure $n reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null } } })
}

if ($rows.Count -gt 0) {
	New-Item -ItemType Directory -Path $outDir -Force -WhatIf:$false | Out-Null
	$rows | Export-Csv -Path (Join-Path $outDir 'service-review.csv') -NoTypeInformation -WhatIf:$false
	$bad = @($rows | Where-Object { $_.Status -in 'Insecure', 'Review' }).Count
	Write-Log -Level Info "Service config: $($rows.Count) setting(s) checked, $bad need attention - $outDir\service-review.csv."
} else {
	Write-Log -Level Info 'Service config: no server roles found to check.'
}
Write-Log -Level Info 'Service config: done.'
