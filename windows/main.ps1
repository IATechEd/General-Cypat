#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
	# Comma-separated menu numbers or script names (e.g. 'LocalPolicy,Services'), or 'all'.
	[string]$Category,
	# No prompts: every Confirm-Action answers No. For headless/VM test runs.
	[switch]$Unattended
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

foreach ($module in Get-ChildItem -Path (Join-Path $PSScriptRoot 'lib') -Filter '*.psm1') {
	# -Global: category scripts are invoked with "&" below, which gives them a
	# fresh scope that only sees module functions if those modules were
	# imported globally. Category scripts assume Write-Log/Confirm-Action/
	# Set-RegistryValue/Backup-CategoryState are already available - they
	# must be run through this orchestrator, not standalone.
	Import-Module $module.FullName -Force -Global
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runDir = Join-Path $PSScriptRoot "state\$timestamp"
# -WhatIf:$false - the run's own log/report folder is written even in a preview.
New-Item -ItemType Directory -Path $runDir -Force -WhatIf:$false | Out-Null
Set-LogFile -Path (Join-Path $runDir 'execution.log')
Set-StateRoot -Path $runDir
Set-Unattended -Enabled $Unattended.IsPresent
Set-DryRun -Enabled ([bool]$WhatIfPreference)

# Preserve an existing Desktop report or unrelated file. File.Copy refuses
# overwrite even if another process creates the chosen name concurrently.
function Copy-ReviewReportSafely {
	param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Desktop)
	$index = 0
	do {
		$name = if ($index -eq 0) { 'Hardening Review.html' } else { "Hardening Review ($index).html" }
		$destination = Join-Path $Desktop $name
		$index++
	} while (Test-Path -LiteralPath $destination)
	[IO.File]::Copy($Source, $destination, $false)
	return $destination
}

# Unqualified RDP names refer to local users; domain names, UPNs and SIDs
# are verified later by Services, where the account is resolved by SID.
function Get-LocalRdpName {
	param([string]$Identity)
	if ($Identity -match '^S-1-\d+(?:-\d+)+$') { return $null }
	if ($Identity -match '^\.\\(.+)$') { return $Matches[1] }
	if ($Identity -match '[@\\]') { return $null }
	return $Identity
}

#
# Scenario config - fill in cnf\scenario.psd1 from the README before running.
# $Scenario is a plain variable (not module state), so it's readable by
# category scripts invoked with "&" below via normal scope inheritance.
#
$scenarioPath = Join-Path $PSScriptRoot 'cnf\scenario.psd1'
$Scenario = @{ CriticalServices = @(); ProtectedServices = @(); RdpRequired = $false; RdpAllowedUsers = @(); DefaultPassword = ''; NoUpdates = $false }
if (Test-Path $scenarioPath) {
	try {
		$loaded = Import-PowerShellDataFile -Path $scenarioPath
		foreach ($key in $loaded.Keys) { $Scenario[$key] = $loaded[$key] }
	} catch {
		# A typo here would otherwise silently drop every protection.
		Write-Log -Level Error "Could not read cnf\scenario.psd1: $($_.Exception.Message)"
		if (-not (Confirm-Action 'Continue WITHOUT critical-service/RDP protection (n = stop and fix the file)')) { exit 2 }
	}
	# Entries must be service *names*; accept a display name and convert it,
	# and stop on anything that matches no installed service (a typo there
	# means that service isn't protected).
	$resolved = @()
	foreach ($entry in @($Scenario.CriticalServices | Where-Object { $_ })) {
		$svc = Get-Service -Name $entry -ErrorAction SilentlyContinue
		if (-not $svc) { $svc = Get-Service -DisplayName $entry -ErrorAction SilentlyContinue }
		if ($svc) {
			$resolved += @($svc | ForEach-Object { $_.Name })
			if (@($svc | ForEach-Object { $_.Name }) -notcontains $entry) { Write-Log -Level Info "cnf\scenario.psd1: '$entry' is a display name - protecting service '$(@($svc | ForEach-Object { $_.Name }) -join ', ')'." }
		} else {
			Write-Log -Level Error "cnf\scenario.psd1: CriticalServices entry '$entry' matches no installed service (check: Get-Service *name*)."
			if (-not (Confirm-Action "Continue with '$entry' unprotected")) { exit 2 }
		}
	}
	$Scenario.CriticalServices = $resolved
	foreach ($user in @($Scenario.RdpAllowedUsers | Where-Object { $_ })) {
		$localName = Get-LocalRdpName -Identity $user
		if ($localName -and -not (Get-LocalUser -Name $localName -ErrorAction SilentlyContinue)) {
			Write-Log -Level Warn "cnf\scenario.psd1: RdpAllowedUsers entry '$user' is not a local user - it won't be added to Remote Desktop Users."
		} elseif (-not $localName) {
			Write-Log -Level Info "cnf\scenario.psd1: RdpAllowedUsers entry '$user' will be verified by SID when Services runs."
		}
	}
} else {
	Write-Log -Level Warn 'cnf\scenario.psd1 not found - no critical-service or RDP protection is configured.'
	if (-not (Confirm-Action 'Continue WITHOUT scenario protection (n = stop and configure the scenario)')) { exit 2 }
}
# Only cnf\scenario.psd1 names critical services (the README is read for users
# only). CSSClient is the CyberPatriot scoring client; READMEs say never to stop it.
$Scenario.CriticalServices = @(@($Scenario.CriticalServices) + 'CSSClient' | Where-Object { $_ } | Select-Object -Unique)
# RDP listed as critical in the scenario file means RDP must keep working: guard SessionEnv, keep
# the RDP firewall access and NLA/membership handling engaged, exactly as if the scenario
# file said RdpRequired. Never turns the flag off.
if (-not $Scenario.RdpRequired -and @($Scenario.CriticalServices) -contains 'TermService') {
	$Scenario.RdpRequired = $true
	Write-Log -Level Info 'RDP is a critical service (scenario file): treating RdpRequired as true.'
}
Write-Log -Level Info ("Scenario: {0} critical service(s), RDP required = {1}" -f `
	@($Scenario.CriticalServices).Count, $Scenario.RdpRequired)

#
# Precondition checks
#
$errors = @()
if (-not (Test-IsAdministrator)) { $errors += 'Must run PowerShell as Administrator.' }
if ($PSVersionTable.PSVersion -lt [version]'5.1') { $errors += 'Requires PowerShell 5.1 or newer.' }

if ($errors.Count -ge 1) {
	Write-Log -Level Error ($errors + "Failed $($errors.Count) startup checks.")
	if (-not (Confirm-Action 'Proceed anyway')) { exit 3 }
} else {
	Write-Log -Level Info 'Passed environment checks.'
}

#
# Service roles: detect what is installed and ask which ones the README says are
# required, so nobody has to remember service names or dependencies. Selected
# roles are protected for this run only (cnf\scenario.psd1 is not rewritten).
# Skipped when unattended: only the scenario file's protections apply then.
#
$selectedRoles = @()
if ($Unattended) {
	Write-Log -Level Info 'Unattended: service-role picker skipped; only cnf\scenario.psd1 protections apply.'
} else {
	try {
		$detectedRoles = @(Get-DetectedServiceRole)
		$selectedRoles = @(Select-ServiceRole -Roles $detectedRoles)
		$selectedRoles = @($selectedRoles + @(Select-OtherService))
		if ($selectedRoles.Count -gt 0) {
			$Scenario = Add-ServiceRoleProtection -Scenario $Scenario -Roles $selectedRoles
			Write-Log -Level Info ("Required roles: {0}. Protected: {1} service(s) plus {2} dependency/companion service(s); RDP required = {3}" -f `
				(($selectedRoles | ForEach-Object { $_.Name }) -join ', '), @($Scenario.CriticalServices).Count, @($Scenario.ProtectedServices).Count, $Scenario.RdpRequired)
		} else {
			Write-Log -Level Info 'No roles marked required; only cnf\scenario.psd1 protections apply.'
		}
	} catch {
		Write-Log -Level Warn "Service-role picker failed ($($_.Exception.Message)); using cnf\scenario.psd1 only."
	}
}

#
# Category discovery & selection
#
$categoryScripts = Get-ChildItem -Path (Join-Path $PSScriptRoot 'scripts') -Filter '*.ps1' -Recurse | Sort-Object Name

if ($categoryScripts.Count -eq 0) {
	Write-Log -Level Error 'No category scripts found under scripts\.'
	exit 4
}

Write-Host "`nAvailable hardening categories:`n"
for ($i = 0; $i -lt $categoryScripts.Count; $i++) {
	Write-Host ('  [{0}] {1}' -f ($i + 1), $categoryScripts[$i].BaseName)
}

if ($Unattended -and -not $Category) {
	Write-Log -Level Error '-Unattended needs -Category (numbers, names, or all) - there is nobody to answer the menu.'
	exit 5
}
$selection = if ($Category) { $Category } else { Read-Host "`nEnter numbers to run (comma-separated), or 'all'" }

$selected = if ($selection -eq 'all') {
	$categoryScripts
} else {
	$indices = $selection -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object {
		$token = $_
		if ($token -match '^\d+$') { [int]$token - 1 }
		else { for ($i = 0; $i -lt $categoryScripts.Count; $i++) { if ($categoryScripts[$i].BaseName -eq $token) { $i } } }
	} | Where-Object { $_ -ge 0 -and $_ -lt $categoryScripts.Count } | Select-Object -Unique
	if (@($indices).Count -eq 0) { @() } else { $categoryScripts | Select-Object -Index $indices }
}

if (@($selected).Count -eq 0) {
	Write-Log -Level Error "No valid categories selected from input '$selection'."
	exit 5
}

#
# Execution
#
$results = @()
foreach ($script in $selected) {
	Write-Log -Level Info "Running $($script.BaseName)..."
	try {
		if ($WhatIfPreference) { & $script.FullName -WhatIf } else { & $script.FullName }
		$results += [pscustomobject]@{ Category = $script.BaseName; Status = 'OK' }
		Write-Log -Level Info "$($script.BaseName) completed."
	} catch {
		Write-Log -Level Error "$($script.BaseName) failed: $($_.Exception.Message)"
		$results += [pscustomobject]@{ Category = $script.BaseName; Status = "FAILED: $($_.Exception.Message)" }
	}
}

#
# Summary
#
Write-Host "`n=== Summary ===" -ForegroundColor Magenta
$results | Format-Table -AutoSize
#
# After-the-script checklist for each role the user marked required.
#
if ($selectedRoles.Count -gt 0) {
	Write-Host "`n=== Still to do by hand (per required role) ===" -ForegroundColor Magenta
	foreach ($role in $selectedRoles) {
		Write-Host "`n$($role.Name):" -ForegroundColor Cyan
		foreach ($item in $role.Checklist) { Write-Host "  [ ] $item" }
	}
	Write-Host ''
}
#
# Review report: users/groups vs README, forensic questions, clues, app
# settings and audit findings in one page. Read-only, so it runs in every
# mode (including -WhatIf); failures here never fail the run.
#
try {
	$findingsFile = Join-Path $runDir 'SystemAudit\findings.txt'
	$findings = if (Test-Path $findingsFile) { @(Get-Content $findingsFile) } else { @() }
	$report = New-ReviewReport -OutDir $runDir -Findings $findings
	try {
		$desktopCopy = Copy-ReviewReportSafely -Source $report -Desktop ([Environment]::GetFolderPath('Desktop'))
		Write-Log -Level Info "Review report: $report (Desktop copy: $desktopCopy)"
	} catch { Write-Log -Level Warn "Review report saved at $report; Desktop copy was not created: $($_.Exception.Message)" }
} catch {
	Write-Log -Level Warn "Could not build the review report: $($_.Exception.Message)"
}
Write-Log -Level Info "Run artifacts saved under $runDir"
if (@($results | Where-Object { $_.Status -ne 'OK' }).Count -gt 0) { exit 1 }
# Explicit: otherwise the last native command's exit code (e.g. winget
# without internet) leaks out as the script's exit code.
exit 0
