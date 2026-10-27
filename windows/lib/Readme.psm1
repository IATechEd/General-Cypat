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

function ConvertFrom-ReadmeText {
	param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
	$lists = @{
		Administrators   = [System.Collections.Generic.List[string]]::new()
		Users            = [System.Collections.Generic.List[string]]::new()
		CriticalServices = [System.Collections.Generic.List[string]]::new()
	}
	$current = $null
	$you = $null
	foreach ($raw in ($Text -split "\r?\n")) {
		$line = $raw.Trim()
		if ($line -match '^Authorized\s+Administrators?\b') { $current = $lists.Administrators; continue }
		if ($line -match '^Authorized\s+Users?\b') { $current = $lists.Users; continue }
		if ($line -match '^Critical\s+Services?\b') { $current = $lists.CriticalServices; continue }
		if ($null -eq $current) { continue }
		if ($line -eq '') {
			# A blank line ends the list once it has entries (lists are
			# sometimes separated from their heading by a blank line too).
			if ($current.Count -gt 0) { $current = $null }
			continue
		}
		if ($line -match '^password\s*:') { continue }
		# Anything prose-like (a heading, a sentence) ends the list.
		if ($line -match ':' -or $line -match '[.!?]$' -or ($line -split '\s+').Count -gt 4) { $current = $null; continue }
		$name = ($line -replace '^[-*\u2022]\s*', '' -replace '\(\s*you\s*\)', '').Trim()
		if ($line -match '\(\s*you\s*\)') { $you = $name }
		if ($name) { $current.Add($name) }
	}
	$admins = @($lists.Administrators | Select-Object -Unique)
	return [pscustomobject]@{
		Administrators   = $admins
		Users            = @($lists.Users | Select-Object -Unique | Where-Object { $_ -notin $admins })
		CriticalServices = @($lists.CriticalServices | Select-Object -Unique)
		You              = $you
		Parsed           = ($lists.Administrators.Count + $lists.Users.Count) -gt 0
	}
}

function Get-DocumentText {
	param([Parameter(Mandatory)][string]$Path)
	switch ([IO.Path]::GetExtension($Path).ToLower()) {
		'.txt' { return Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue }
		{ $_ -in '.html', '.htm' } {
			$raw = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
			if (-not $raw) { return $null }
			return ConvertFrom-Html $raw
		}
		'.rtf' {
			$raw = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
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
			$target = (Get-Content -Path $Path -ErrorAction SilentlyContinue | Where-Object { $_ -match '^URL=' } | Select-Object -First 1) -replace '^URL=', ''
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

# README instructions that change what's safe to automate.
function Test-ReadmeForbidsUpdates {
	param([string]$Text)
	# About the machine itself ("do not update the server"), not an app
	# ("don't update Firefox").
	$verb = "(do not|don't|dont|never|should not|must not)\s+(update|upgrade|patch)"
	$target = "(\s+(the|this|any))?\s*(server|machine|computer|system|windows|os\b|operating system|[.!]|$)"
	return [bool]($Text -and ($Text -match "(?im)$verb$target" -or $Text -match '(?i)no (windows |os )?updates (should|may|are to) be installed'))
}

Export-ModuleMember -Function ConvertFrom-Html, ConvertFrom-ReadmeText, Get-DocumentText, Find-ScenarioReadme, Get-ScenarioReadmeText, Test-ReadmeForbidsUpdates
