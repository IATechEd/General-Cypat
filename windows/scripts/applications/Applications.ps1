[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Applications: checking prohibited software and app security settings.'
$appDir = Join-Path (Get-StateRoot) 'Applications'
$readmeText = Get-ScenarioReadmeText -NoOpen

#
# Report only: potentially unwanted software. Nothing is uninstalled - only
# the README (and you) can say what an image needs, and removing a required
# program is a penalty. The list goes to the log, to
# state\<run>\Applications\software-review.csv, and to the review report.
#
$systemSoftware = '(?i)^(Microsoft|Windows|Update for|Security Update|Intel|Realtek|NVIDIA|AMD )|Visual C\+\+|\.NET|Redistributable|Runtime|WebView2|OneDrive|VMware|Hyper-V|PC Health|Update Health|CyberPatriot|CCS Client'
$suspectNames = @(Get-SuspectSoftware | ForEach-Object { $_.DisplayName })
$installed = @(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
		'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
		'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
		Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and $_.ReleaseType -notmatch 'Update|Hotfix' } |
		Sort-Object DisplayName -Unique)

function Test-MentionedInReadme {
	param($Name)
	if (-not $readmeText) { return $false }
	# The product's own name word: skip vendors and filler ("Google Chrome" ->
	# Chrome, "Jellyfin Media Player" -> Jellyfin). Only one word is used, so
	# generic words like "Media" can't match README prose.
	$vendors = '^(google|mozilla|oracle|adobe|apple|the|microsoft)$'
	$word = @($Name -split '[\s\-\(\),]+' | Where-Object { $_.Length -ge 3 -and $_ -notmatch '^\d' -and $_ -notmatch $vendors }) | Select-Object -First 1
	if (-not $word) { return $false }
	return $readmeText -match "(?i)(?<![A-Za-z0-9])$([regex]::Escape($word))(?![A-Za-z0-9])"
}

$review = foreach ($app in $installed) {
	$suspect = $app.DisplayName -in $suspectNames
	$mentioned = Test-MentionedInReadme $app.DisplayName
	$mention = Get-ReadmeMention -Text $readmeText -Name $app.DisplayName
	$says = if ($mention) { " README says: ""$($mention.Sentence)""" } else { '' }
	$reason = if ($mention) { "README context: verify the instructions.$says" }
	elseif ($suspect -and -not $mentioned) { 'Hacking/remote-access/P2P tool, not in README - likely prohibited' }
	elseif ($suspect -and $mention.Stance -eq 'required') { "Tool the README seems to require - keep unless it says otherwise.$says" }
	elseif ($suspect) { "Tool the README mentions - required or prohibited?$says" }
	elseif ($readmeText -and -not $mentioned -and $app.DisplayName -notmatch $systemSoftware -and $app.Publisher -notmatch '(?i)^Microsoft') { 'Not mentioned in README - authorized?' }
	else { $null }
	if (-not $reason) { continue }
	[pscustomobject]@{
		Program     = $app.DisplayName
		Version     = $app.DisplayVersion
		Publisher   = $app.Publisher
		InstallDate = $app.InstallDate
		Location    = $(if ($app.InstallLocation) { $app.InstallLocation.Trim('"') } else { '' })
		Reason      = $reason
		Uninstall   = $app.UninstallString
	}
}
# Tool folders copied in rather than installed (no uninstall entry).
$toolFolders = '(?i)^(nmap|zenmap|burp\s?suite\w*|metasploit\w*|cain|john(theripper)?|hashcat|ophcrack|wireshark|netcat|mimikatz|angry ?ip ?scanner)$'
foreach ($root in "$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:SystemDrive\") {
	foreach ($dir in (Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $toolFolders })) {
		$registered = @($installed | Where-Object { $_.InstallLocation -and $_.InstallLocation.Trim('"').TrimEnd('\') -ieq $dir.FullName }).Count -gt 0
		if ($registered) { continue }
		$review += [pscustomobject]@{ Program = $dir.Name; Version = ''; Publisher = ''; InstallDate = ''; Location = $dir.FullName
			Reason = 'Tool folder with no uninstall entry (copied in)'; Uninstall = 'delete the folder' }
	}
}
$review = @($review)
if ($review.Count -gt 0) {
	$appDirOut = Join-Path (Get-StateRoot) 'Applications'
	New-Item -ItemType Directory -Path $appDirOut -Force -WhatIf:$false | Out-Null
	$review | Export-Csv -Path (Join-Path $appDirOut 'software-review.csv') -NoTypeInformation -WhatIf:$false
	foreach ($r in $review) { Write-Log -Level Warn "Software to review: $($r.Program) $($r.Version) - $($r.Reason)" }
	Write-Log -Level Info "Software review list: $appDirOut\software-review.csv (nothing was uninstalled)."
}

#
# Tier 2: FileZilla Client minimum TLS version (0=1.0 ... 3=1.3). Scored on
# images that ship FileZilla; 1.3 can't talk to very old FTPS servers,
# hence asked. The original filezilla.xml is backed up first.
#
$fzConfigs = @(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
		Get-Item -LiteralPath (Join-Path $_.FullName 'AppData\Roaming\FileZilla\filezilla.xml') -ErrorAction SilentlyContinue
	} | Where-Object { (Select-String -LiteralPath $_.FullName -Pattern '<Setting name="Minimum TLS Version">[0-2]</Setting>' -Quiet) })
if ($fzConfigs -and (Confirm-Action "Set FileZilla minimum TLS version to 1.3 for: $(($fzConfigs | ForEach-Object { $_.Directory.Parent.Parent.Parent.Name }) -join ', ')")) {
	if (Get-Process -Name filezilla -ErrorAction SilentlyContinue) {
		Write-Log -Level Warn 'FileZilla is running - it rewrites its settings on exit; close it and re-run this category if the change is lost.'
	}
	foreach ($cfg in $fzConfigs) {
		if (-not $PSCmdlet.ShouldProcess($cfg.FullName, 'Minimum TLS 1.3')) { continue }
		New-Item -ItemType Directory -Path $appDir -Force | Out-Null
		Copy-Item -LiteralPath $cfg.FullName -Destination (Join-Path $appDir "filezilla-$($cfg.Directory.Parent.Parent.Parent.Name).xml") -Force
		$text = [IO.File]::ReadAllText($cfg.FullName)
		$text = $text -replace '<Setting name="Minimum TLS Version">[0-2]</Setting>', '<Setting name="Minimum TLS Version">3</Setting>'
		[IO.File]::WriteAllText($cfg.FullName, $text, [Text.UTF8Encoding]::new($false))
		Write-Log -Level Info "FileZilla minimum TLS set to 1.3 in $($cfg.FullName)."
	}
}

Write-Log -Level Info 'Applications: done.'
