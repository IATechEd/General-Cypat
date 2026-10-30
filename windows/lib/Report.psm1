#
# Review report: everything that needs a human decision, in one HTML page.
# Read-only - it changes nothing on the system. main.ps1 writes it at the
# end of every run (including -WhatIf) to state\<run>\ReviewReport.html and
# copies it to the operator's Desktop.
#

function ConvertTo-HtmlText {
	param($Text)
	return [System.Net.WebUtility]::HtmlEncode("$Text")
}

function New-HtmlTable {
	# $Rows: objects; $Columns: property names; rows with a 'Flag' property
	# get highlighted (warn/bad/ok).
	param([object[]]$Rows, [string[]]$Columns)
	if (-not $Rows -or $Rows.Count -eq 0) { return '<p class="muted">None.</p>' }
	$sb = [System.Text.StringBuilder]::new()
	[void]$sb.Append('<table><tr>')
	foreach ($c in $Columns) { [void]$sb.Append("<th>$(ConvertTo-HtmlText $c)</th>") }
	[void]$sb.Append('</tr>')
	foreach ($r in $Rows) {
		$cls = if ($r.PSObject.Properties['Flag'] -and $r.Flag) { " class=""$($r.Flag)""" } else { '' }
		[void]$sb.Append("<tr$cls>")
		foreach ($c in $Columns) { [void]$sb.Append("<td>$(ConvertTo-HtmlText $r.$c)</td>") }
		[void]$sb.Append('</tr>')
	}
	[void]$sb.Append('</table>')
	return $sb.ToString()
}

function Get-ReviewData {
	$builtInRid = '-(500|501|503|504)$'
	$readmeText = Get-ScenarioReadmeText -NoOpen
	$roster = if ($readmeText) { ConvertFrom-ReadmeText -Text $readmeText } else { $null }
	$rosterUsable = $roster -and $roster.Parsed -and -not $roster.RosterNeedsReview
	# @(...) around the whole if: a one-name list would otherwise become a
	# plain string, and string + array concatenates instead of combining.
	$admins = @(if ($roster) { $roster.Administrators })
	$authUsers = @(if ($roster) { $roster.Users })
	$authorized = @($admins) + @($authUsers)

	$adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue
	$adminSids = @(if ($adminGroup) { Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction SilentlyContinue |
			Where-Object { $_.ObjectClass -eq 'User' } | ForEach-Object { $_.SID.Value } })

	#
	# Users vs README
	#
	$users = foreach ($u in Get-LocalUser) {
		$builtIn = $u.SID.Value -match $builtInRid
		$isAdmin = if ($adminGroup) { $adminSids -contains $u.SID.Value } else { $null }
		$role = if (-not $rosterUsable) { 'Unknown - review README' } elseif ($u.Name -in $admins) { 'Admin' } elseif ($u.Name -in $authUsers) { 'User' } elseif ($builtIn) { 'built-in' } else { 'NOT LISTED' }
		$actions = @()
		if ($rosterUsable -and -not $builtIn) {
			if ($role -eq 'NOT LISTED') { $actions += $(if ($u.Enabled) { 'Not in README: verify and disable if unauthorized' } else { 'Not in README: disabled; verify against the README' }) }
			elseif ($null -ne $isAdmin -and $isAdmin -and $role -eq 'User') { $actions += 'Remove from Administrators' }
			elseif ($null -ne $isAdmin -and -not $isAdmin -and $role -eq 'Admin') { $actions += 'Add to Administrators' }
			if ($role -in 'Admin', 'User' -and -not $u.Enabled) { $actions += 'Enable account' }
		}
		if (-not $builtIn -and $u.Name -ne $roster.You) {
			if (-not $u.PasswordRequired) { $actions += 'Password not required' }
			if ($u.PasswordLastSet -and $u.PasswordLastSet -lt (Get-Date).AddDays(-90)) { $actions += 'Old password: set a strong one' }
		}
		if ($u.Name -match '[^\x20-\x7E]') { $actions += 'Name has invisible/look-alike characters' }
		[pscustomobject]@{
			Name        = $u.Name
			Enabled     = $u.Enabled
			Admin       = $isAdmin
			README      = $role
			PasswordSet = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'never' }
			Description = $u.Description
			Action      = $actions -join '; '
			Flag        = if ($actions | Where-Object { $_ -match 'Not in README|Remove from|invisible' }) { 'bad' } elseif ($actions) { 'warn' } else { '' }
		}
	}
	$missing = @(if ($rosterUsable) { $authorized | Where-Object { $_ -notin @(Get-LocalUser | ForEach-Object { $_.Name }) } | ForEach-Object {
			[pscustomobject]@{ Name = $_; README = $(if ($_ -in $admins) { 'Admin' } else { 'User' }); Action = 'Listed in README but no account exists: create it'; Flag = 'bad' }
		} })

	#
	# Groups: privileged groups should only hold authorized admins; custom
	# groups are listed in full (and flagged if the README mentions them).
	#
	$privileged = 'Administrators', 'Remote Desktop Users', 'Backup Operators', 'Power Users', 'Remote Management Users',
	'Network Configuration Operators', 'Hyper-V Administrators', 'Event Log Readers', 'Distributed COM Users', 'Cryptographic Operators'
	$groups = foreach ($g in Get-LocalGroup) {
		$members = @(Get-LocalGroupMember -Group $g.Name -ErrorAction SilentlyContinue)
		$names = @($members | ForEach-Object { ($_.Name -split '\\')[-1] })
		$custom = $g.SID.Value -match '^S-1-5-21-'
		if (-not $members -and -not $custom) { continue }
		$notes = @()
		if ($g.Name -in $privileged -and $rosterUsable) {
			$extra = @($members | Where-Object { $_.ObjectClass -eq 'User' -and $_.PrincipalSource -eq 'Local' } |
					ForEach-Object { ($_.Name -split '\\')[-1] } | Where-Object { $_ -notin $admins -and $_ -ne 'Administrator' })
			if ($extra) { $notes += "Not listed as an administrator; verify group membership: $($extra -join ', ')" }
		}
		if ($custom) {
			$notes += 'Custom group'
			if ($readmeText -and $readmeText -match [regex]::Escape(($g.Name -split '\s+')[0])) { $notes += 'mentioned in README - check what it says about members' }
		}
		[pscustomobject]@{
			Group   = $g.Name
			Members = $names -join ', '
			Notes   = $notes -join '; '
			Flag    = if ($notes -match 'Not listed as an administrator' -or $custom) { 'warn' } else { '' }
		}
	}

	#
	# Forensic questions (scored text files on Desktops)
	#
	# Each profile's Desktop listed explicitly: in PowerShell 5.1 a wildcard
	# in the parent path plus -File returns nothing.
	$forensicFiles = Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
		Get-ChildItem -LiteralPath (Join-Path $_.FullName 'Desktop') -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*orensic*' }
	}
	$forensics = foreach ($f in $forensicFiles) {
		$lines = @(Get-Content -Path $f.FullName -ErrorAction SilentlyContinue)
		$answerLine = $lines | Where-Object { $_ -match '^\s*ANS\w*:' } | Select-Object -First 1
		$answered = $answerLine -and $answerLine -notmatch '<\s*ENTER HERE\s*>' -and ($answerLine -replace '^\s*ANS\w*:\s*', '').Trim()
		$question = ($lines | Where-Object { $_ -and $_ -notmatch '^\s*(ANS\w*:|Example:)' } | Select-Object -First 3) -join ' '
		[pscustomobject]@{
			File     = $f.Name
			Question = $question
			Answer   = if ($answered) { $answerLine.Trim() } else { '(not answered)' }
			Flag     = if ($answered) { 'ok' } else { 'warn' }
		}
	}

	#
	# Forensic hints: text planted where nobody looks.
	#
	$hints = @()
	foreach ($u in Get-LocalUser) {
		if ($u.SID.Value -notmatch $builtInRid -and $u.Description -and $u.Description -ne $u.Name) {
			$hints += [pscustomobject]@{ Where = "User '$($u.Name)' description"; Text = $u.Description }
		}
	}
	foreach ($key in (Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
		$desc = $key.GetValue('Description', $null, 'DoNotExpandEnvironmentNames')
		$image = "$($key.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames'))"
		# Stock svchost-hosted services describe themselves via "@dll,-id"
		# resources; plain text on one means someone typed it in. (Drivers
		# and standalone services like OpenSSH/VMware legitimately use text.)
		if ($desc -and $desc -notmatch '^@' -and $image -match '(?i)\\svchost\.exe') {
			$hints += [pscustomobject]@{ Where = "Service '$($key.PSChildName)' description"; Text = $desc }
		}
	}

	#
	# Application settings that answer keys score.
	#
	$apps = @()
	$tlsNames = @{ '0' = 'TLS 1.0'; '1' = 'TLS 1.1'; '2' = 'TLS 1.2'; '3' = 'TLS 1.3' }
	foreach ($cfg in (Get-ChildItem -Path "$env:SystemDrive\Users\*\AppData\Roaming\FileZilla\filezilla.xml" -ErrorAction SilentlyContinue)) {
		$m = Select-String -Path $cfg.FullName -Pattern '<Setting name="Minimum TLS Version">(\d)</Setting>' | Select-Object -First 1
		if ($m) {
			$v = $m.Matches[0].Groups[1].Value
			$apps += [pscustomobject]@{ App = 'FileZilla Client'; Setting = "Minimum TLS version ($($cfg.Directory.Parent.Parent.Parent.Name))"; Value = $tlsNames[$v]
				Recommended = 'TLS 1.3 (Edit > Settings > FTP over TLS)'; Flag = $(if ($v -ne '3') { 'warn' } else { 'ok' }) }
		}
	}
	$sshd = "$env:ProgramData\ssh\sshd_config"
	if (Test-Path $sshd) {
		$conf = Get-Content $sshd | Where-Object { $_ -match '^\s*\w' }
		$want = [ordered]@{ PermitEmptyPasswords = 'no'; PermitRootLogin = 'no'; IgnoreRhosts = 'yes'; PasswordAuthentication = 'no'; X11Forwarding = 'no' }
		foreach ($k in $want.Keys) {
			$line = $conf | Where-Object { $_ -match "^\s*$k\s" } | Select-Object -Last 1
			$v = if ($line) { ($line -split '\s+', 2)[1].Trim() } else { '(default)' }
			$apps += [pscustomobject]@{ App = 'OpenSSH Server'; Setting = $k; Value = $v; Recommended = $want[$k]; Flag = $(if ($v -ne $want[$k]) { 'warn' } else { 'ok' }) }
		}
	}

	#
	# Installed software vs README (review before removing anything).
	#
	$suspect = @(Get-SuspectSoftware | ForEach-Object { $_.DisplayName })
	$software = @(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
			'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
			'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
			Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and $_.Publisher -notmatch '(?i)^Microsoft' -and
				$_.DisplayName -notmatch '(?i)Visual C\+\+|\.NET|Redistributable|Runtime|WebView2|VMware|Update Health' } |
			Sort-Object DisplayName -Unique | ForEach-Object {
				$word = @($_.DisplayName -split '[\s\-\(\),]+' | Where-Object { $_.Length -ge 3 -and $_ -notmatch '^\d' -and $_ -notmatch '^(google|mozilla|oracle|adobe|apple|the)$' }) | Select-Object -First 1
				$inReadme = [bool]($readmeText -and $word -and $readmeText -match "(?i)(?<![A-Za-z0-9])$([regex]::Escape($word))(?![A-Za-z0-9])")
				$isSuspect = $_.DisplayName -in $suspect
				$mention = Get-ReadmeMention -Text $readmeText -Name $_.DisplayName
				$says = if ($mention) { " - README: ""$($mention.Sentence)""" } else { '' }
				[pscustomobject]@{
					Program = $_.DisplayName; Version = $_.DisplayVersion; Publisher = $_.Publisher
					README = $(if (-not $readmeText) { '?' } elseif ($mention.Stance) { "mentioned ($($mention.Stance))" } elseif ($inReadme) { 'mentioned' } else { 'not mentioned' })
					Note = $(if ($mention) { "README context; verify instructions$says" }
						elseif ($isSuspect -and -not $inReadme) { 'hacking/remote/P2P tool - review authorization' }
						elseif ($readmeText -and -not $inReadme) { 'not in README - authorized?' } else { '' })
					Flag = $(if ($mention.Stance -eq 'prohibited' -or ($isSuspect -and -not $inReadme)) { 'bad' } elseif (($isSuspect -and $mention.Stance -ne 'required') -or ($readmeText -and -not $inReadme)) { 'warn' } else { '' })
				}
			})

	return [pscustomobject]@{
		Software = $software
		Roster = $roster; Users = @($users); Missing = $missing; Groups = @($groups)
		Forensics = @($forensics); Hints = $hints; Apps = $apps
	}
}

function New-ReviewReport {
	param([Parameter(Mandatory)][string]$OutDir, [string[]]$Findings = @())
	$d = Get-ReviewData
	$serviceCsv = Join-Path $OutDir 'ServiceConfig\service-review.csv'
	$serviceRows = @(if (Test-Path $serviceCsv) { Import-Csv $serviceCsv | Where-Object Status -eq 'Insecure' |
				ForEach-Object { $_ | Add-Member -NotePropertyName Flag -NotePropertyValue $(if ($_.Action -eq 'Fix') { 'bad' } else { 'warn' }) -PassThru } })
	$adCsv = Join-Path $OutDir 'ActiveDirectory\ad-review.csv'
	$adRows = @(if (Test-Path $adCsv) { Import-Csv $adCsv | Where-Object Status -eq 'Insecure' |
				ForEach-Object { $_ | Add-Member -NotePropertyName Flag -NotePropertyValue $(if ($_.Action -eq 'Fix') { 'bad' } else { 'warn' }) -PassThru } })
	$inventoryCsv = Join-Path $OutDir 'SystemAudit\suspicious-items.csv'
	$inventory = @(if (Test-Path $inventoryCsv) { Import-Csv $inventoryCsv | Where-Object Severity -in 'High', 'Medium' | Select-Object -First 300 |
				ForEach-Object { $_ | Add-Member -NotePropertyName Flag -NotePropertyValue $(if ($_.Severity -eq 'High') { 'bad' } else { 'warn' }) -PassThru } })
	$r = $d.Roster
	$css = 'body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}h1{font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #ccc}' +
	'table{border-collapse:collapse;font-size:13px;width:100%}th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}' +
	'th{background:#eee}tr.bad td{background:#fde2e2}tr.warn td{background:#fff4d6}tr.ok td{background:#e6f5e6}.muted{color:#777}li{margin:2px 0}'
	$readme = if ($r -and $r.Parsed -and -not $r.RosterNeedsReview) {
		"<ul><li><b>Authorized administrators:</b> $(ConvertTo-HtmlText ($r.Administrators -join ', '))</li>" +
		"<li><b>Authorized users:</b> $(ConvertTo-HtmlText ($r.Users -join ', '))</li>" +
		"<li><b>You:</b> $(ConvertTo-HtmlText $r.You)</li>" +
		"<li><b>Critical services:</b> $(ConvertTo-HtmlText ($(if ($r.CriticalServices) { $r.CriticalServices -join ', ' } else { 'none listed' })))</li></ul>"
	} else { '<p class="bad">README not found or its user lists may be incomplete - review accounts by hand.</p>' }
	$findingRows = @($Findings | ForEach-Object {
			if ($_ -match '^\[(\w+)\]\s*(.*)$') { [pscustomobject]@{ Area = $Matches[1]; Finding = $Matches[2]; Flag = 'warn' } }
		})

	$html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Hardening review - $env:COMPUTERNAME</title><style>$css</style></head><body>
<h1>Hardening review - $(ConvertTo-HtmlText $env:COMPUTERNAME) - $(Get-Date -Format 'yyyy-MM-dd HH:mm')</h1>
<p class="muted">Read-only report. Nothing listed here was changed automatically - each row needs a decision. Red = likely wrong, yellow = check.</p>
<h2>README</h2>$readme
<h2>Users vs README</h2>$(New-HtmlTable -Rows $d.Users -Columns Name, Enabled, Admin, README, PasswordSet, Description, Action)
$(if ($d.Missing) { '<h3>Missing accounts</h3>' + (New-HtmlTable -Rows $d.Missing -Columns Name, README, Action) })
<h2>Groups</h2>$(New-HtmlTable -Rows $d.Groups -Columns Group, Members, Notes)
<h2>Installed software</h2><p class="muted">Third-party programs vs the README. Remove what's prohibited or unauthorized; keep what the README requires (removing a required app is a penalty).</p>$(New-HtmlTable -Rows $d.Software -Columns Program, Version, Publisher, README, Note)
<h2>Server roles &amp; service configuration</h2><p class="muted">Insecure settings found in installed server roles (web, FTP, SMB, SSH, RDP, DNS, DHCP, databases, PHP, Apache). Red = a fix was offered (re-run ServiceConfig to apply); yellow = review by hand against the README. Full list: <code>$(ConvertTo-HtmlText $serviceCsv)</code>.</p>$(New-HtmlTable -Rows $serviceRows -Columns Service, Setting, Current, Recommended, Note)
$(if (Test-Path $adCsv) { "<h2>Active Directory</h2><p class=""muted"">Domain controller checks. Red = a fix was offered (re-run ActiveDirectory to apply); yellow = decide by hand against the README (group membership, permissions, delegation). Full list: <code>$(ConvertTo-HtmlText $adCsv)</code>.</p>" + (New-HtmlTable -Rows $adRows -Columns Area, Object, Current, Recommended, Note) })
<h2>Suspicious files</h2><p class="muted">High and Medium items from the system-wide file inventory (nothing was removed). Full list incl. Low (media, archives): <code>$(ConvertTo-HtmlText $inventoryCsv)</code> - open in Excel or <code>Import-Csv</code>.</p>$(New-HtmlTable -Rows $inventory -Columns Severity, Category, Path, Reason, Signed, Modified)
<h2>Forensic questions</h2>$(New-HtmlTable -Rows $d.Forensics -Columns File, Question, Answer)
<h2>Forensic hints</h2><p class="muted">Free text found in places that normally hold none - often a planted clue or message.</p>$(New-HtmlTable -Rows $d.Hints -Columns Where, Text)
<h2>Application settings</h2>$(New-HtmlTable -Rows $d.Apps -Columns App, Setting, Value, Recommended)
<h2>System audit findings</h2>$(New-HtmlTable -Rows $findingRows -Columns Area, Finding)
</body></html>
"@
	if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force -WhatIf:$false | Out-Null }
	$path = Join-Path $OutDir 'ReviewReport.html'
	[IO.File]::WriteAllText($path, $html, [Text.UTF8Encoding]::new($false))
	return $path
}

Export-ModuleMember -Function New-ReviewReport, Get-ReviewData
