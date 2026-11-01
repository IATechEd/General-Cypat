# Read-only FileZilla/Chrome review regression tests. No Windows configuration is changed.
# Run: pwsh -NoProfile -File tests/ServiceConfig.Review.Tests.ps1
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../scripts/service-config/ServiceConfig.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw "ServiceConfig parse errors: $errors" }
foreach ($name in 'Add-ServiceReview', 'Invoke-FileZillaReview', 'Invoke-RdpGroupReview', 'Invoke-FirefoxReview', 'Get-ChromeHttpsPolicySnapshot', 'Invoke-ChromeHttpsReview') {
	$fn = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
	if (-not $fn) { throw "Missing function: $name" }
	. ([scriptblock]::Create($fn.Extent.Text))
}
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
function Write-Log { param($Level, $Message) }
# A review must never enter the mutation/prompt/restart path, even if fixes are authorized.
function Invoke-ServiceFixes { throw 'Unexpected fix request' }
function Confirm-Action { throw 'Unexpected confirmation' }
function Set-RegistryValue { throw 'Unexpected registry write' }
function Restart-ServiceIfRunning { throw 'Unexpected restart' }
$rows = [System.Collections.Generic.List[object]]::new()
Invoke-FileZillaReview -Services @([pscustomobject]@{ Name = 'filezilla-server'; DisplayName = 'FileZilla Server' })
Assert-True ($rows.Count -eq 2) 'FileZilla requires distinct AutoBan and administration checks.'
Assert-True (@($rows | Where-Object { $_.Status -ne 'Review' -or $_.Action -ne 'Report' -or $_.Current -ne 'not determined' }).Count -eq 0) 'Unknown server settings must remain review-only.'
Assert-True ($rows[0].Note -match 'zero duration' -and $rows[0].Note -match 'Legacy releases') 'AutoBan guidance must cover current and legacy consoles without choosing thresholds.'
Assert-True ($rows[1].Note -match 'saved GUI connection password does not prove' -and $rows[1].Note -match 'required remote administration') 'Admin guidance must distinguish GUI credentials and preserve access.'
$rows.Clear()
Invoke-FileZillaReview -Services @()
Assert-True ($rows.Count -eq 0) 'Absent FileZilla services must not generate findings.'

# RDP group inspection must respect localization and avoid false empty passes.
function Get-LocalGroup { [CmdletBinding()] param($SID) if ($SID -ne 'S-1-5-32-555') { throw 'Wrong SID' }; if ($script:rdpGroupFailure) { throw 'Group unavailable' }; [pscustomobject]@{ Name='Bureau distant' } }
function Get-LocalGroupMember { [CmdletBinding()] param($Group) if ($Group -ne 'Bureau distant') { throw 'Wrong group' }; $script:rdpMembers }
$script:rdpGroupFailure=$false
$script:rdpMembers=@([pscustomobject]@{ Name='DOMAIN\alice'; SID=[pscustomobject]@{ Value='S-1-5-21-9-8-7-1001' } })
Invoke-RdpGroupReview
Assert-True ($rows.Count -eq 1 -and $rows[0].Current -match 'DOMAIN\\alice' -and $rows[0].Current -match 'S-1-5-21-9-8-7-1001' -and $rows[0].Status -eq 'Review') 'RDP review must retain full identity and use localized group.'
$rows.Clear(); $script:rdpGroupFailure=$true
Invoke-RdpGroupReview
Assert-True ($rows.Count -eq 1 -and $rows[0].Current -eq 'not determined' -and $rows[0].Note -match 'incomplete') 'Unreadable RDP group must not appear empty or secure.'
$rows.Clear(); $script:rdpGroupFailure=$false; $script:rdpMembers=@()
Invoke-RdpGroupReview
Assert-True ($rows.Count -eq 1 -and $rows[0].Current -eq 'no direct members found' -and $rows[0].Note -match 'Administrators') 'Empty direct group must not imply no effective RDP access.'
$rows.Clear()

# Firefox is review-only; absence must not imply secure configuration.
function Test-Path { param($LiteralPath, $ErrorAction) if ($script:firefoxUnreadable) { throw 'Access denied' }; return $script:firefoxInstalled }
$script:firefoxInstalled = $false; $script:firefoxUnreadable = $false
Invoke-FirefoxReview
Assert-True ($rows.Count -eq 0) 'No Firefox evidence should not produce browser findings.'
$script:firefoxInstalled = $true
Invoke-FirefoxReview
Assert-True ($rows.Count -eq 3) 'Firefox must prompt review of HTTPS-only, pop-ups and updates.'
Assert-True (@($rows | Where-Object { $_.Status -ne 'Review' -or $_.Action -ne 'Report' -or $_.Current -ne 'not determined' }).Count -eq 0) 'Firefox checks must remain unknown and report-only.'
Assert-True (@($rows | Where-Object { $_.Note -notmatch 'about:policies' -or $_.Note -notmatch 'profile' }).Count -eq 0) 'Firefox review must explain policy and profile scope.'
$rows.Clear(); $script:firefoxInstalled = $false; $script:firefoxUnreadable = $true
Invoke-FirefoxReview
Assert-True ($rows.Count -eq 3 -and $rows[0].Note -match 'incomplete') 'Unreadable evidence must not be treated as absent.'
$rows.Clear()

# Test the real registry reader on hosts without a Windows registry. It must fail closed.
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
	$snapshot = Get-ChromeHttpsPolicySnapshot -Hive LocalMachine -View Registry64
	Assert-True ($snapshot.State -eq 'unreadable' -and $snapshot.Allowlist -eq 'not determined') 'Registry failure must not become an absent policy or a pass.'
}

# Mock registry evidence, not the review logic. Four scopes/views must stay independent.
$script:snapshots = @{}
$script:requests = @()
function Get-ChromeHttpsPolicySnapshot {
	param($Hive, $View)
	$source = "$Hive/$View"
	$script:requests += $source
	if ($script:snapshots.ContainsKey($source)) { return $script:snapshots[$source] }
	return [pscustomobject]@{ Source = $source; Evidence = $false; State = 'absent'; Values = @{}; Allowlist = 'absent' }
}
function Test-Path { param($LiteralPath, $PathType) return $script:chromeInstalled }
function New-Snapshot($Source, $Only, $Upgrade, $Allowlist = 'absent') {
	[pscustomobject]@{ Source = $Source; Evidence = $true; State = 'read'; Values = @{ HttpsOnlyMode = $Only; HttpsUpgradesEnabled = $Upgrade }; Allowlist = $Allowlist }
}
$script:chromeInstalled = $false
Invoke-ChromeHttpsReview
Assert-True ($rows.Count -eq 0) 'No Chrome installation or registry evidence should mean no Chrome findings.'
Assert-True (($script:requests | Select-Object -Unique).Count -eq 4) 'Both machine/current-user hives and registry views must be inspected.'
$script:chromeInstalled = $true
Invoke-ChromeHttpsReview
Assert-True ($rows.Count -eq 12) 'Installed Chrome with absent policies still requires review in all scopes/views.'
Assert-True (@($rows | Where-Object Current -match 'not configured').Count -eq 8) 'Missing policy must not imply an HTTPS-only default.'
$rows.Clear(); $script:chromeInstalled = $false
$script:snapshots['LocalMachine/Registry64'] = New-Snapshot 'LocalMachine/Registry64' @{ Kind = 'String'; Value = 'force_enabled' } @{ Kind = 'DWord'; Value = 1 } 'present (2 stored entries; contents not evaluated)'
$script:snapshots['CurrentUser/Registry32'] = New-Snapshot 'CurrentUser/Registry32' @{ Kind = 'String'; Value = 'disallowed' } @{ Kind = 'DWord'; Value = 0 }
Invoke-ChromeHttpsReview
Assert-True ($rows.Count -eq 12) 'Policy-only installation evidence must trigger review.'
Assert-True (@($rows | Where-Object { $_.Status -ne 'Review' -or $_.Action -ne 'Report' }).Count -eq 0) 'Conflicting or apparently secure stored values must never yield an effective pass or fixes.'
Assert-True (@($rows | Where-Object Current -match '^force_enabled .*version support unverified').Count -eq 1) 'HTTPS-only evidence needs version caveat.'
Assert-True (@($rows | Where-Object Current -match '^disallowed').Count -eq 1) 'User scope must not be overwritten by machine scope.'
Assert-True (@($rows | Where-Object Current -match 'automatic upgrades are distinct').Count -eq 2) 'HTTPS upgrades must not be confused with HTTPS-only enforcement.'
Assert-True (@($rows | Where-Object { $_.Note -notmatch 'chrome://policy' -or $_.Note -notmatch 'other users, profiles, recommended and cloud' }).Count -eq 0) 'Review must explain scope, effective policy and exceptions.'
$rows.Clear()
$script:snapshots['LocalMachine/Registry64'] = New-Snapshot 'LocalMachine/Registry64' @{ Kind = 'DWord'; Value = 1 } @{ Kind = 'String'; Value = '1' }
$script:snapshots['CurrentUser/Registry32'] = New-Snapshot 'CurrentUser/Registry32' @{ Kind = 'String'; Value = 'future-value-secret' } @{ Kind = 'DWord'; Value = 2 }
$script:snapshots['LocalMachine/Registry32'] = [pscustomobject]@{ Source = 'LocalMachine/Registry32'; Evidence = $false; State = 'unreadable'; Values = @{}; Allowlist = 'not determined' }
Invoke-ChromeHttpsReview
Assert-True (@($rows | Where-Object Current -match '^unrecognized').Count -eq 4) 'Wrong types and unknown values need review, not coercion.'
Assert-True (@($rows | Where-Object Current -match 'registry unreadable').Count -eq 2) 'Access errors must remain unknown.'
Assert-True (($rows | ConvertTo-Csv -NoTypeInformation | Out-String) -notmatch 'future-value-secret') 'Arbitrary policy data must not leak into the report.'
$rows.Clear()
$script:snapshots = @{}
$script:snapshots['LocalMachine/Registry64'] = New-Snapshot 'LocalMachine/Registry64' @{ Kind = 'String'; Value = 'force_balanced_enabled' } @{ Kind = 'DWord'; Value = 1 }
Invoke-ChromeHttpsReview
Assert-True (@($rows | Where-Object Current -match '^force_balanced_enabled .*version support unverified').Count -eq 1) 'Balanced policy needs version review, not a strict-mode verdict.'
# Execute the complete script with server-role APIs mocked. This exercises
# discovery, CSV output, attention counts and separation from the fix path.
& {
	$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('service-review-' + [guid]::NewGuid().ToString('N'))
	$Scenario = @{ CriticalServices = @() }
	$testServices = @([pscustomobject]@{ Name = 'filezilla-server'; DisplayName = 'FileZilla Server'; Status = 'Stopped' })
	$messages = [System.Collections.Generic.List[string]]::new()
	function Get-StateRoot { return $testRoot }
	function Write-Log { param($Level, $Message) $messages.Add($Message) }
	function Get-Service { param($Name) if ($Name) { return $testServices | Where-Object Name -eq $Name }; return $testServices }
	function global:Get-ServiceInventory { param($ClassName) }
	function Get-Item { param($Path) }
	function Get-ItemProperty { param($Path, $Name) }
	function Test-Path { param($Path, $LiteralPath, $PathType) return $false }
	function sc.exe { param($Command, $Name) if ($Command -ne 'qfailure') { throw 'Unexpected service mutation' }; return 'RESTART' }
	try {
		& $path
		$csv = @(Import-Csv -LiteralPath (Join-Path $testRoot 'ServiceConfig/service-review.csv'))
		$fz = @($csv | Where-Object Service -eq 'FileZilla Server')
		Assert-True ($fz.Count -eq 2) 'Full script must route detected FileZilla services to specific review checks.'
		Assert-True (@($fz | Where-Object { $_.Status -ne 'Review' -or $_.Action -ne 'Report' }).Count -eq 0) 'CSV must retain review-only status.'
		$count = @($csv | Where-Object { $_.Status -in 'Insecure', 'Review' }).Count
		Assert-True (@($messages | Where-Object { $_ -match "$count need attention" }).Count -eq 1) 'Summary must include unresolved review findings.'
		$testServices = @([pscustomobject]@{ Name = 'FileZillaClient'; DisplayName = 'FileZilla Client'; Status = 'Stopped' })
		# A separate output directory avoids mistaking the previous CSV for this run.
		$testRoot = Join-Path $testRoot 'client-only'
		& $path
		$csvPath = Join-Path $testRoot 'ServiceConfig/service-review.csv'
		if ([IO.File]::Exists($csvPath)) {
			Assert-True (@(Import-Csv -LiteralPath $csvPath | Where-Object Service -eq 'FileZilla Server').Count -eq 0) 'Client-only detection must not imply a FileZilla Server role.'
		}
	} finally {
		# Both fixture outputs share this uniquely generated temporary root.
		if ((Split-Path -Leaf $testRoot) -eq 'client-only') { $testRoot = Split-Path -Parent $testRoot }
		Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
	}
}
Write-Host 'ServiceConfig review checks passed.'
