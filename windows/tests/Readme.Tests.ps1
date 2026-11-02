# Run with: pwsh -NoProfile -File tests/Readme.Tests.ps1
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/Readme.psm1') -Force

function Assert-Equal($Actual, $Expected, $Message) {
	if ($Actual -ne $Expected) { throw "$Message (expected '$Expected', got '$Actual')" }
}

$text = "Authorized Administrators:`nalice (you)`n`nAuthorized Users:`nbob`ncarol`n`nCritical Services:`nW3SVC"
$roster = ConvertFrom-ReadmeText -Text $text
Assert-Equal ($roster.Administrators -join ',') 'alice' 'Administrator parsing'
Assert-Equal ($roster.Users -join ',') 'bob,carol' 'User parsing'
Assert-Equal $roster.You 'alice' 'Primary user parsing'
Assert-Equal ($roster.CriticalServices -join ',') 'W3SVC' 'Critical service parsing'
Assert-Equal $roster.RosterNeedsReview $false 'Complete roster review flag'

$partial = ConvertFrom-ReadmeText -Text "Authorized Administrators:`nalice`n`nAuthorized Users:`nbob`n`ncarol`n`nCritical Services:`nW3SVC"
Assert-Equal $partial.RosterNeedsReview $true 'Blank-separated user must require manual review'
$partial = ConvertFrom-ReadmeText -Text "Authorized Administrators:`nalice"
Assert-Equal $partial.RosterNeedsReview $true 'Missing user heading must require manual review'

foreach ($sentence in @('Do not remove Wireshark.', 'Wireshark is not prohibited.', 'Wireshark is prohibited.')) {
	$mention = Get-ReadmeMention -Text $sentence -Name 'Wireshark 4.4.0'
	Assert-Equal $mention.Sentence $sentence 'README context'
	Assert-Equal $mention.Stance '' 'README context must not imply a decision'
}
Write-Host 'README parsing and context checks passed.'

# A sentence-like line inside the user list is ambiguous: it could be a name or prose.
$ambiguous = ConvertFrom-ReadmeText -Text "Authorized Administrators:`noperator`n`nAuthorized Users:`nfirst user`nThis list is not complete.`nlater user"
if (-not $ambiguous.RosterNeedsReview) { throw 'An ambiguous roster terminator must not certify a partial user list.' }

# Names ending in an abbreviation period are names: kept, normalized, and the printed form is an alternate.
$suffix = ConvertFrom-ReadmeText -Text "Authorized Administrators:`noperator (you)`n`nAuthorized Users:`nfirst user`nName Jr.`nlater user`n`nCompetition Guidelines`nDo not remove users."
if ($suffix.RosterNeedsReview) { throw 'A suffix-period name must not force roster review.' }
if (($suffix.Users -join '|') -ne 'first user|Name Jr|later user') { throw "Suffix name roster wrong: $($suffix.Users -join '|')" }
if (($suffix.AlternateNames -join '|') -ne 'Name Jr.') { throw 'Printed suffix spelling must be kept as an alternate.' }

# Prose that merely starts with 'Authorized administrator...' is not a roster heading.
$prose = ConvertFrom-ReadmeText -Text "Authorized Administrators:`noperator`n`nAuthorized Users:`nfirst user`n`nAuthorized administrator passwords were correct last audit,`nbut are not guaranteed to be accurate."
if ($prose.RosterNeedsReview -or ($prose.Users -join '|') -ne 'first user') { throw 'Prose starting with Authorized administrator must not hijack the roster.' }

# Critical services listed one per paragraph (blank lines between) are all kept.
$crit = ConvertFrom-ReadmeText -Text "Critical Services:`n`n`n`tRDP`n`n`tSMB`n`n`nAuthorized Administrators:`noperator (you)`n`nAuthorized Users:`nfirst user"
if (($crit.CriticalServices -join '|') -ne 'RDP|SMB') { throw "Critical services across blank lines wrong: $($crit.CriticalServices -join '|')" }

# Prose instructions to create an account yield the quoted name only.
$instr = @(Get-ReadmeAccountInstruction -Text "Dictator has decided to add a new Player onto the team. Please create a properly secured Account for Player 'Achraf Hakimi'. Do not change the time zone.")
if (($instr -join '|') -ne 'Achraf Hakimi') { throw "Account instruction parsing wrong: $($instr -join '|')" }
if (@(Get-ReadmeAccountInstruction -Text "Do not remove 'Wireshark'. Critical software includes Firefox.").Count -ne 0) { throw 'Unrelated quoted words must not become accounts.' }
$curly = @(Get-ReadmeAccountInstruction -Text ('Please create a user for ' + [char]0x201C + 'Marta Vieira' + [char]0x201D + ' on this PC.'))
if (($curly -join '|') -ne 'Marta Vieira') { throw 'Curly-quoted names must parse.' }

# Updates reader: forbids PATCHING, not an OS version upgrade; apps are not the machine.
foreach ($forbid in 'Please do not update the server.', 'Do not install Windows updates on this computer.', 'Please DO NOT UPDATE this image.',
	'You must not apply any security updates.', 'Do not update or upgrade the machine.', 'Never patch the system.', "Don't download updates for this VM.") {
	if (-not (Test-ReadmeForbidsUpdates $forbid)) { throw "Must forbid updates: $forbid" }
}
foreach ($allow in 'Do NOT attempt to upgrade the operating system on this machine.', 'Do not upgrade Windows 11 to a newer version.',
	'Install updates but do not upgrade the OS.', "Don't update Firefox.", 'Updates are allowed; keep the system patched.', 'It is team policy to use only Windows 11.') {
	if (Test-ReadmeForbidsUpdates $allow) { throw "Must NOT forbid updates: $allow" }
}
# Role names map to real service names.
if ((Get-ReadmeServiceAlias -Entry 'RDP') -notcontains 'TermService') { throw 'RDP must map to TermService.' }
if ((Get-ReadmeServiceAlias -Entry 'RDP with IPsec') -notcontains 'TermService') { throw 'RDP with IPsec must map to TermService.' }
if ((Get-ReadmeServiceAlias -Entry 'Remote Desktop (NLA)') -notcontains 'TermService') { throw 'Remote Desktop (NLA) must map to TermService.' }
if (((Get-ReadmeServiceAlias -Entry 'AD DS') -join ',') -ne 'NTDS,KDC') { throw 'AD DS must map to NTDS and KDC.' }
foreach ($web in 'Apache', 'Apache HTTP Server', 'Apache2.4', 'httpd') { if ((Get-ReadmeServiceAlias -Entry $web) -notcontains 'Apache2.4') { throw "$web must map to Apache2.4." } }
if ((Get-ReadmeServiceAlias -Entry 'FileZilla Server') -notcontains 'FileZillaServer') { throw 'FileZilla Server must map to FileZillaServer.' }
if (@(Get-ReadmeServiceAlias -Entry 'PHP').Count -ne 0) { throw 'PHP has no service of its own.' }
if ((Get-ReadmeServiceAlias -Entry 'DHCP') -notcontains 'DHCPServer') { throw 'DHCP must map to DHCPServer.' }
if ((Get-ReadmeServiceAlias -Entry 'SMB') -notcontains 'LanmanServer') { throw 'SMB must map to LanmanServer.' }
if (@(Get-ReadmeServiceAlias -Entry 'Notepad++').Count -ne 0) { throw 'Unknown terms must map to nothing.' }
# Helper services without a listener would make Firewall.ps1 fail closed; never alias to them.
foreach ($term in 'RDP', 'RDP with IPsec', 'SMB', 'DNS', 'IIS', 'FTP', 'SSH', 'SQL Server', 'MySQL', 'AD DS', 'DHCP') {
	foreach ($helper in 'UmRdpService', 'SessionEnv', 'LanmanWorkstation', 'WAS') {
		if ((Get-ReadmeServiceAlias -Entry $term) -contains $helper) { throw "$term must not alias to helper service $helper." }
	}
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('readme-encoding-' + [guid]::NewGuid() + '.txt')
$name = 'Mbapp' + [char]0xE9
$content = "Authorized Administrators:`n$name (you)`n`nAuthorized Users:`nalice"
try {
	foreach ($encoding in @([Text.UTF8Encoding]::new($false), [Text.Encoding]::Unicode, [Text.Encoding]::GetEncoding(1252))) {
		[IO.File]::WriteAllText($temp, $content, $encoding)
		$decoded = Get-DocumentText -Path $temp
		Assert-Equal $decoded $content "Scenario decoding ($($encoding.WebName))"
		Assert-Equal (ConvertFrom-ReadmeText -Text $decoded).You $name 'Primary account identity must retain accents'
	}
} finally { Remove-Item -LiteralPath $temp -ErrorAction SilentlyContinue }
Write-Host 'Scenario text encoding checks passed.'

# Paragraph-separated rosters with "user:password" rows and a parenthesised heading.
$paraReadme = "Authorized Administrators (user:password):`n`nfrodo:Pa`$`$w0rd10 (YOU)`n`ngandalf:Pa`$`$w0rd10`n`nAuthorized Users:`n`ngandalf`n`nelrond`n`naragorn`n`nCritical Services:`n`nSMTP (MailEnable)`n`nHTTP (IIS)"
$paraParsed = ConvertFrom-ReadmeText -Text $paraReadme
Assert-Equal ($paraParsed.Administrators -join ',') 'frodo,gandalf' 'Admins with user:password rows'
Assert-Equal ($paraParsed.Users -join ',') 'elrond,aragorn' 'Paragraph-separated users'
Assert-Equal $paraParsed.You 'frodo' 'Primary account from user:password row'
Assert-Equal $paraParsed.RosterNeedsReview $false 'Complete paragraph roster is trusted'
Assert-Equal ((Get-ReadmeServiceAlias -Entry 'HTTP (IIS)') -join ',') 'W3SVC' 'HTTP (IIS) alias'
Assert-Equal ((Get-ReadmeServiceAlias -Entry 'SMTP (MailEnable)') -join ',') 'MESMTPCS,MEMTAS' 'SMTP (MailEnable) alias'
Assert-Equal (Get-ReadmePasswordLength -Text 'Please enforce this by setting the minimum password length to exactly 10.') 10 'README password length'
Assert-Equal (Get-ReadmePasswordLength -Text 'no length given') $null 'No README password length'
Write-Host 'Paragraph roster and password length checks passed.'
