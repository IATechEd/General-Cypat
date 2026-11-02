#
# Finding and reading the scenario README, and parsing what the scripts can
# use from it: the account roster and the critical services list.
#
#   Critical Services:
#   LanmanServer
#
#   Authorized Administrators:
#   harambe (you)
#       password: ...
#
#   Authorized Users:
#   fox
#   harold
#
# ConvertFrom-ReadmeText/ConvertFrom-Html are pure text in/out so they can
# be tested anywhere; the rest touches the filesystem.
#

function ConvertFrom-Html {
	param([Parameter(Mandatory)][AllowEmptyString()][string]$Html)
	# Headings become blank-line-separated so they end any list above them
	# (Aeacus READMEs put "<h2>Competition Guidelines</h2>" right after the
	# user list).
	$text = $Html -replace '(?is)<(script|style)[^>]*>.*?</\1>', '' `
		-replace '(?i)<h\d[^>]*>|</h\d>', "`n`n" `
		-replace '(?i)<br\s*/?>|</(p|div|li|tr|pre|ul|ol)>', "`n" `
		-replace '<[^>]+>', ''
	return [System.Net.WebUtility]::HtmlDecode($text)
}

function Get-ReadmeServiceAlias {
	# README critical-service entries are often role names ("RDP", "SMB"), not
	# service names. Return the Windows service that LISTENS for such a role.
	# The result also feeds Firewall.ps1, which must prepare inbound access for
	# every critical service, so helper services hosted in a shared svchost
	# (UmRdpService, SessionEnv, LanmanWorkstation, ...) are deliberately not
	# returned: they have no listener and would make the firewall fail closed.
	param([Parameter(Mandatory)][string]$Entry)
	# "HTTP (IIS)", "SMTP (MailEnable)": the product in parentheses names the
	# service better than the protocol outside it.
	if ($Entry -match '^\s*([^()]+?)\s*\(([^()]+)\)\s*$') {
		$inner = @(Get-ReadmeServiceAlias -Entry $Matches[2])
		if ($inner.Count -gt 0) { return $inner }
	}
	$term = ($Entry -replace '[^\w\s.+-]', ' ').Trim()
	switch -Regex ($term) {
		# "RDP", "RDP with IPsec", "Remote Desktop (NLA)" ...
		'(?i)\b(RDP|Remote\s+Desktop|Terminal\s+Services?)\b' { return @('TermService') }
		'(?i)^(AD(\s*DS)?|AD\s+Domain\s+Services|Active\s+Directory(\s+Domain\s+Services)?|Domain\s+Controller)$' { return @('NTDS', 'KDC') }
		'(?i)^(DHCP|DHCP\s+Server)$' { return @('DHCPServer') }
		'(?i)^(SMB|CIFS|File\s+(and\s+Printer\s+)?Shar(e|ing)|Samba|Network\s+Shares?)$' { return @('LanmanServer') }
		'(?i)^(DNS|DNS\s+Server)$' { return @('DNS') }
		'(?i)^(IIS|Web(\s+Server)?|World\s+Wide\s+Web(\s+Publishing)?|HTTP)$' { return @('W3SVC') }
		'(?i)^(FTP|FTP\s+Server)$' { return @('FTPSVC') }
		'(?i)^(SSH|OpenSSH)$' { return @('sshd') }
		'(?i)^(SQL(\s+Server)?|MS\s*SQL|MSSQL)$' { return @('MSSQLSERVER') }
		'(?i)^(MySQL|MariaDB)$' { return @('MySQL', 'MariaDB', 'MySQL80', 'MySQL57', 'MySQL56') }
		# Web server entries: "Apache", "Apache HTTP Server", "Apache2.4", "httpd"
		'(?i)^(Apache(\s*HTTP(\s*Server)?)?|Apache\s*2(\.\d)?|httpd)$' { return @('Apache2.4', 'Apache2.2', 'Apache2', 'Apache', 'httpd') }
		'(?i)^FileZilla(\s*Server)?$' { return @('FileZillaServer') }
		# MailEnable: the SMTP connector listens; the MTA relays for it.
		'(?i)^Mail\s*Enable(\s*(SMTP|Mail))?$' { return @('MESMTPCS', 'MEMTAS') }
		default { return @() }
	}
}

function Get-ReadmeAccountInstruction {
	# README prose sometimes asks for a new account without listing it in the
	# roster ("Please create a properly secured Account for Player 'Achraf Hakimi'").
	# Return the quoted account names from sentences that ask to create/add a
	# user/player/account. Names are short, letter-based, and only suggestions:
	# callers must show them to a human before acting.
	param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
	$names = [System.Collections.Generic.List[string]]::new()
	foreach ($sentence in ($Text -split '(?<=[.!?])\s+|\r?\n')) {
		if ($sentence -notmatch '(?i)\b(create|add|set\s+up|make)\b' -or $sentence -notmatch '(?i)\b(account|user|player|member)\b') { continue }
		foreach ($m in [regex]::Matches($sentence, "['\u2018\u201C\""]([\p{L}][\p{L}'\u2019.-]*(?:\s+[\p{L}][\p{L}'\u2019.-]*){0,3})['\u2019\u201D\""]")) {
			$name = $m.Groups[1].Value.Trim()
			if ($name.Length -ge 3 -and $name.Length -le 40 -and $name -notin $names) { $names.Add($name) }
		}
	}
	return @($names)
}

function ConvertFrom-ReadmeText {
	param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
	$lists = @{
		Administrators   = [System.Collections.Generic.List[string]]::new()
		Users            = [System.Collections.Generic.List[string]]::new()
		CriticalServices = [System.Collections.Generic.List[string]]::new()
	}
	$alternates = [System.Collections.Generic.List[string]]::new()
	$current = $null
	$you = $null
	$seenAdmins = $false
	$seenUsers = $false
	$afterBlank = $false
	$possibleOmittedEntry = $false
	$allLines = @($Text -split "\r?\n")
	$credList = $false      # heading says entries are "user:password"
	$headingBlank = $false  # blank line right after the heading: one entry per paragraph
	$entryLike = '^[-*\u2022]?\s*[\w.-]{1,20}(\s*:\s*\S+)?(\s*\(\s*you\s*\))?\s*$'
	for ($li = 0; $li -lt $allLines.Count; $li++) {
		$raw = $allLines[$li]
		$line = $raw.Trim()
		if ($line -match '^Authorized\s+(Administrators?|Admins?)(\s+(and|&)\s+(Standard\s+)?Users?)?\s*(\([^)]*\))?\s*:?\s*$') { $current = $lists.Administrators; $seenAdmins = $true; $afterBlank = $false; $credList = $line -match '\([^)]*pass'; $headingBlank = $false; continue }
		if ($line -match '^Authorized\s+(Standard\s+)?Users?\s*(\([^)]*\))?\s*:?\s*$') { $current = $lists.Users; $seenUsers = $true; $afterBlank = $false; $credList = $line -match '\([^)]*pass'; $headingBlank = $false; continue }
		if ($line -match '^Critical\s+Services?\b') { $current = $lists.CriticalServices; $afterBlank = $false; continue }
		if ($null -eq $current -and $afterBlank -and $line) {
			# A username after a blank could be part of the preceding list.
			# Do not assume which interpretation is correct.
			if ($line -match '^[-*\u2022]?\s*[\w.-]{1,20}(\s*\(\s*you\s*\))?\s*$') { $possibleOmittedEntry = $true }
			$afterBlank = $false
		}
		if ($null -eq $current) { continue }
		if ($line -eq '') {
			# Critical services are often one <li> per paragraph, so blank lines
			# do not end that list; it ends at the next heading or prose line.
			if ([object]::ReferenceEquals($current, $lists.CriticalServices)) { continue }
			# A blank line ends the list once it has entries (lists are
			# sometimes separated from their heading by a blank line too).
			if ($current.Count -eq 0 -and ([object]::ReferenceEquals($current, $lists.Administrators) -or [object]::ReferenceEquals($current, $lists.Users))) { $headingBlank = $true }
			if ($current.Count -gt 0 -and $headingBlank -and ([object]::ReferenceEquals($current, $lists.Administrators) -or [object]::ReferenceEquals($current, $lists.Users))) {
				# One entry per paragraph: stay in the list while the next
				# non-blank line still looks like an entry.
				$nextLine = $null
				for ($k = $li + 1; $k -lt $allLines.Count; $k++) { if ($allLines[$k].Trim()) { $nextLine = $allLines[$k].Trim(); break } }
				if ($nextLine -and $nextLine -match $entryLike -and ($credList -or $nextLine -notmatch ':')) { continue }
			}
			if ($current.Count -gt 0) { $afterBlank = [object]::ReferenceEquals($current, $lists.Administrators) -or [object]::ReferenceEquals($current, $lists.Users); $current = $null }
			continue
		}
		if ($line -match '^password\s*:') { continue }
		# "name:password (YOU)" rows: keep only the name.
		if ($credList -and $line -match '^([-*\u2022]?\s*[\w.-]{1,20})\s*:\s*\S+?(\s*\(\s*you\s*\))?\s*$') { $line = $Matches[1] + $(if ($line -match '\(\s*you\s*\)') { ' (YOU)' } else { '' }) }
		# Anything prose-like (a heading, a sentence) ends the list.
		# "Neymar Jr." / "Dr. Who"-style entries end in an abbreviation period but
		# are names, not sentences. Only a short line whose last token is a known
		# suffix or a single initial qualifies.
		$nameWithSuffix = $line -match "(?i)^[\p{L}][\p{L}'\u2019.-]*(\s+[\p{L}][\p{L}'\u2019.-]*){0,3}\s(Jr|Sr|Dr|St|[A-Z])\.$"
		if ($line -match ':' -or ($line -match '[.!?]$' -and -not $nameWithSuffix) -or ($line -split '\s+').Count -gt 4) {
			# An unexpected terminator can also be a roster entry (e.g. a
			# name with a suffix). Never certify the preceding partial list.
			if ([object]::ReferenceEquals($current, $lists.Administrators) -or [object]::ReferenceEquals($current, $lists.Users)) { $possibleOmittedEntry = $true }
			$current = $null; continue
		}
		$name = ($line -replace '^[-*\u2022]\s*', '' -replace '\(\s*you\s*\)', '').Trim()
		if ($nameWithSuffix -and -not [object]::ReferenceEquals($current, $lists.CriticalServices)) {
			# Accounts are normally created without the abbreviation period. Keep
			# the printed spelling as an alternate so neither form looks unauthorized.
			$alternates.Add($name)
			$name = $name.TrimEnd('.')
		}
		if ($line -match '\(\s*you\s*\)') { $you = $name }
		if ($name) { $current.Add($name) }
	}
	$admins = @($lists.Administrators | Select-Object -Unique)
	return [pscustomobject]@{
		Administrators   = $admins
		Users            = @($lists.Users | Select-Object -Unique | Where-Object { $_ -notin $admins })
		CriticalServices = @($lists.CriticalServices | Select-Object -Unique)
		You              = $you
		AlternateNames   = @($alternates | Select-Object -Unique)
		Parsed           = ($lists.Administrators.Count + $lists.Users.Count) -gt 0
		RosterNeedsReview = (-not $seenAdmins -or -not $seenUsers -or $possibleOmittedEntry)
	}
}

function Read-ScenarioTextFile {
	param([Parameter(Mandatory)][string]$Path)
	# Windows PowerShell defaults to the system ANSI code page. Scenario
	# documents commonly use UTF-8, including names that must match exactly.
	try { $bytes = [IO.File]::ReadAllBytes($Path) }
	catch { Write-Verbose "Could not read scenario document '$Path'."; return $null }
	if ($bytes.Length -ge 2 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254) { return [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2) }
	if ($bytes.Length -ge 2 -and $bytes[0] -eq 254 -and $bytes[1] -eq 255) { return [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2) }
	try { return ([Text.UTF8Encoding]::new($false, $true)).GetString($bytes).TrimStart([char]0xFEFF) }
	catch [Text.DecoderFallbackException] { return [Text.Encoding]::GetEncoding(1252).GetString($bytes) }
}

function Get-DocumentText {
	param([Parameter(Mandatory)][string]$Path)
	switch ([IO.Path]::GetExtension($Path).ToLower()) {
		'.txt' { return Read-ScenarioTextFile -Path $Path }
		{ $_ -in '.html', '.htm' } {
			$raw = Read-ScenarioTextFile -Path $Path
			if (-not $raw) { return $null }
			return ConvertFrom-Html $raw
		}
		'.rtf' {
			$raw = Read-ScenarioTextFile -Path $Path
			if (-not $raw) { return $null }
			# Best-effort RTF strip, not a full parser.
			return ($raw -replace '\\par[d]?', "`n" -replace '\\[a-zA-Z]+-?\d* ?', '' -replace '[{}]', '')
		}
		'.docx' {
			try {
				Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
				$zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
				try {
					$entry = $zip.Entries | Where-Object { $_.FullName -eq 'word/document.xml' }
					if (-not $entry) { return $null }
					$reader = New-Object System.IO.StreamReader($entry.Open())
					$xml = $reader.ReadToEnd()
					$reader.Dispose()
					return ($xml -replace '</w:p>', "`n" -replace '<[^>]+>', '')
				} finally { $zip.Dispose() }
			} catch { return $null }
		}
		'.lnk' {
			# e.g. Aeacus: firefox.exe "C:\aeacus\assets\ReadMe.html" - the
			# document is usually the argument, not the target.
			try {
				$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($Path)
				foreach ($candidate in @(($lnk.Arguments -replace '"', '').Trim(), $lnk.TargetPath)) {
					if ($candidate -and $candidate -notmatch '\.exe$' -and (Test-Path -LiteralPath $candidate)) { return Get-DocumentText -Path $candidate }
					if ($candidate -match '^https?://') { return Get-WebText $candidate }
				}
			} catch { return $null }
			return $null
		}
		'.url' {
			# Official CyberPatriot READMEs are Internet Shortcuts.
			$target = ((Read-ScenarioTextFile -Path $Path) -split '\r?\n' | Where-Object { $_ -match '^URL=' } | Select-Object -First 1) -replace '^URL=', ''
			if (-not $target) { return $null }
			if ($target -match '^file:') { return Get-DocumentText -Path ([uri]$target).LocalPath }
			return Get-WebText $target
		}
		default { return $null }
	}
}

function Get-WebText {
	param([string]$Uri)
	try { return ConvertFrom-Html (Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop).Content }
	catch { Write-Log -Level Warn "README points to $Uri but it couldn't be fetched: $($_.Exception.Message)"; return $null }
}

# The folder this toolkit lives in - its own README.md/scenario.psd1 must
# never be mistaken for the scenario README (people run it from the Desktop).
$script:ToolRoot = Split-Path -Parent $PSScriptRoot

function Find-ScenarioReadme {
	$docTypes = '.txt', '.rtf', '.docx', '.html', '.htm', '.url', '.lnk', '.pdf'
	# "readme" anywhere in the name (official images use "CyberPatriot README"),
	# scenario/instructions only as a fallback name.
	$isCandidate = {
		param($f)
		$f.Extension -in $docTypes -and $f.Name -match '(?i)read.?me|scenario|instructions' -and
		-not $f.FullName.StartsWith($script:ToolRoot, [StringComparison]::OrdinalIgnoreCase)
	}
	$desktops = @("$env:PUBLIC\Desktop", "$env:USERPROFILE\Desktop") +
		@(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'Desktop' }) |
		Select-Object -Unique | Where-Object { Test-Path $_ }
	$files = @(foreach ($d in $desktops) { Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { & $isCandidate $_ } })
	# Where the scoring engines keep it, regardless of Desktop shortcuts.
	foreach ($dir in 'C:\CyberPatriot', 'C:\aeacus\assets') {
		$files += @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { & $isCandidate $_ })
	}
	if ($files.Count -eq 0) {
		$files = @(foreach ($d in $desktops) {
				Get-ChildItem -LiteralPath $d -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue | Where-Object { & $isCandidate $_ }
			})
	}
	return @($files | Sort-Object FullName -Unique)
}

# Returns the combined README text, or $null. PDFs are opened for the
# operator (not parsed) unless -NoOpen.
function Get-ScenarioReadmeText {
	param([switch]$NoOpen)
	$files = Find-ScenarioReadme
	if ($files.Count -eq 0) { return $null }
	Write-Log -Level Info "README candidate(s): $(($files | ForEach-Object { $_.FullName }) -join ', ')"
	$text = ''
	foreach ($f in $files) {
		if ($f.Extension -eq '.pdf') {
			if (-not $NoOpen) {
				Write-Log -Level Warn "'$($f.Name)' is a PDF - not parsed. Opening it for you instead."
				try { Invoke-Item -Path $f.FullName } catch { Write-Log -Level Warn "Could not open '$($f.Name)': $($_.Exception.Message)" }
			}
			continue
		}
		$t = Get-DocumentText -Path $f.FullName
		if ($t) { $text += "`n$t" } else { Write-Log -Level Warn "Could not extract text from '$($f.Name)' - open it manually." }
	}
	if ($text.Trim()) { return $text } else { return $null }
}

# "set the minimum password length to exactly 10" -> 10. Returns $null when the
# README gives no length (callers keep their own baseline).
function Get-ReadmePasswordLength {
	param([string]$Text)
	if (-not $Text) { return $null }
	if ($Text -match '(?i)min(?:imum)?\.?\s+password\s+length[^.\d\r\n]{0,60}?(\d{1,2})\b') {
		$n = [int]$Matches[1]
		if ($n -ge 1 -and $n -le 24) { return $n }
	}
	return $null
}

# README instructions that change what's safe to automate.
function Test-ReadmeForbidsUpdates {
	param([string]$Text)
	# About the machine itself ("do not update the server", "do not install Windows
	# updates"), not an app ("don't update Firefox"). An OS *upgrade* ban ("do not
	# upgrade the operating system", "do not upgrade Windows 11 to a newer version")
	# stops a version change, not patching, so "upgrade" alone does not count.
	if (-not $Text) { return $false }
	$not = "(?:do\s+not|don't|dont|never|should\s+not|must\s+not|shouldn't|mustn't|please\s+do\s+not)"
	$machine = "(?:\s+(?:the|this|any|that|our))?\s*(?:server|machine|computer|system|windows|os\b|operating system|image|vm\b|virtual machine|pc\b|laptop|workstation|host|box|[.!]|$)"
	$verb = "(?:update|patch)(?:\s+or\s+(?:upgrade|patch|update))?"
	if ($Text -match "(?im)\b$not\s+$verb$machine") { return $true }
	# "do not install/apply/download (any) (Windows) updates/patches"
	if ($Text -match "(?im)\b$not\s+(?:install|apply|download|run|perform)\s+(?:any\s+|all\s+|the\s+)?(?:windows\s+|security\s+|os\s+)?(?:updates?|patches|hotfixes?)\b") { return $true }
	return [bool]($Text -match '(?i)no (windows |os )?updates (should|may|are to) be installed')
}

# What the README says about a program: the sentence that names it and
# whether that sentence reads as prohibited or required. Uses the product's
# own name word ("Google Chrome" -> Chrome) so vendors and filler can't match.
# Returns $null when the README doesn't mention it.
function Get-ReadmeMention {
	param([string]$Text, [string]$Name)
	if (-not $Text -or -not $Name) { return $null }
	$vendors = '^(google|mozilla|oracle|adobe|apple|the|microsoft)$'
	$word = @($Name -split '[\s\-\(\),]+' | Where-Object { $_.Length -ge 3 -and $_ -notmatch '^\d' -and $_ -notmatch $vendors }) | Select-Object -First 1
	if (-not $word) { return $null }
	$pattern = "(?i)(?<![A-Za-z0-9])$([regex]::Escape($word))(?![A-Za-z0-9])"
	if ($Text -notmatch $pattern) { return $null }
	# Sentence (or list line) containing the first mention.
	$sentence = @([regex]::Split($Text, '(?<=[.!?])\s+|\r?\n') | Where-Object { $_ -match $pattern } | Select-Object -First 1)[0]
	$sentence = ($sentence -replace '\s+', ' ').Trim()
	if ($sentence.Length -gt 220) { $sentence = $sentence.Substring(0, 220) + '...' }
	# A keyword match cannot reliably interpret negation or multiple mentions.
	# Show the context for human review without classifying the instruction.
	return [pscustomobject]@{ Word = $word; Sentence = $sentence; Stance = '' }
}

Export-ModuleMember -Function Get-ReadmeAccountInstruction, Get-ReadmeServiceAlias, ConvertFrom-Html, ConvertFrom-ReadmeText, Get-DocumentText, Find-ScenarioReadme, Get-ScenarioReadmeText, Test-ReadmeForbidsUpdates, Get-ReadmePasswordLength, Get-ReadmeMention
