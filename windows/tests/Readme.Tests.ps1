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

$ambiguous = ConvertFrom-ReadmeText -Text "Authorized Administrators:`noperator`n`nAuthorized Users:`nfirst user`nName Jr.`nlater user"
if (-not $ambiguous.RosterNeedsReview) { throw 'An ambiguous roster terminator must not certify a partial user list.' }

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
