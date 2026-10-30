# Mocked policy-flow regression tests; no Windows policy or accounts are changed.
# Run with: pwsh -NoProfile -File tests/LocalPolicy.Tests.ps1
$ErrorActionPreference = 'Stop'
function Write-Log { param($Level, $Message) }
function Backup-CategoryState { param($Category) $global:testRoot }
function Get-ScenarioReadmeText { param([switch]$NoOpen) $null }
function Get-ItemProperty { param($Path) [pscustomobject]@{ DefaultUserName = 'operator' } }
function Get-LocalUser {
	[CmdletBinding()] param($Name)
	if ($Name -eq 'operator') { [pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-1000' }; PasswordLastSet = $global:primaryLastSet } }
	if ($Name -eq 'worker') { [pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-1001' } } }
}
function Get-CimInstance {
	[CmdletBinding()] param($ClassName, $Filter)
	switch ($ClassName) {
		Win32_ComputerSystem { [pscustomobject]@{ PartOfDomain = $false; DomainRole = 0 } }
		Win32_Service {
			if ($global:mode -eq 'service-error') { Write-Error 'Service enumeration denied' }
			if ($global:servicePrincipal) { [pscustomobject]@{ StartName = $global:servicePrincipal } }
			if ($global:mode -eq 'blank-service') { [pscustomobject]@{ StartName = '' } }
		}
		Win32_UserAccount {
			if ($global:mode -eq 'expiry-error') { Write-Error 'Expiry query failed' }
			if ($global:mode -eq 'missing-account') { return }
			[pscustomobject]@{ LocalAccount = ($global:mode -ne 'domain-account'); PasswordExpires = $(if ($global:mode -eq 'unknown-expiry') { $null } else { $global:mode -eq 'expiring' }) }
		}
	}
}
function Get-ScheduledTask {
	[CmdletBinding()] param()
	if ($global:mode -eq 'task-error') { Write-Error 'Task enumeration denied' }
	if ($global:taskPrincipal) { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $global:taskPrincipal } } }
	if ($global:mode -eq 'group-task') { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = ''; GroupId = 'S-1-5-32-545' } } }
}
function Set-LocalUser {
	[CmdletBinding()] param($Name, $PasswordNeverExpires)
	if ($global:mode -eq 'primary-error') { throw 'Primary protection denied' }
	$global:protectedAccounts += $Name
}
function net { $global:netCalls += ($args -join ' '); $global:LASTEXITCODE = 0 }
function secedit { $global:LASTEXITCODE = 0 }
function Read-PrivilegeRights { param($InfPath) @{} }
function Get-UserRightsPlan { param($Current, $ServiceAccounts) @{ Notes = @(); Changes = @{} } }
function Set-RegistryValue { param($Path, $Name, $Type, $Value, $SnapshotDir) }
function Confirm-Action { param($Question) $false }
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
$global:testRoot = Join-Path ([IO.Path]::GetTempPath()) ('local-policy-tests-' + [guid]::NewGuid())
$oldTemp = $env:TEMP
$env:TEMP = $global:testRoot
$env:USERNAME = 'operator'; $env:COMPUTERNAME = 'host'
$Scenario = @{ CriticalServices = @(); RdpRequired = $false }
New-Item -ItemType Directory -Path $global:testRoot | Out-Null
try {
	foreach ($case in @(
		@{ Mode = 'safe'; Service = $null; Task = $null; Apply = $true },
		@{ Mode = 'safe'; Service = 'LocalSystem'; Apply = $true },
		@{ Mode = 'safe'; Service = '.\worker'; Apply = $true },
		@{ Mode = 'safe'; Task = 'S-1-5-21-1-1001'; Apply = $true },
		@{ Mode = 'service-error'; Apply = $false },
		@{ Mode = 'task-error'; Apply = $false },
		@{ Mode = 'blank-service'; Apply = $false },
		@{ Mode = 'group-task'; Apply = $false },
		@{ Mode = 'safe'; Service = 'missing-worker'; Apply = $false },
		@{ Mode = 'safe'; Task = 'worker@unresolvable.invalid'; Apply = $false },
		@{ Mode = 'expiring'; Service = 'worker'; Apply = $false },
		@{ Mode = 'unknown-expiry'; Task = 'S-1-5-21-1-1001'; Apply = $false },
		@{ Mode = 'expiry-error'; Service = 'worker'; Apply = $false },
		@{ Mode = 'missing-account'; Service = 'worker'; Apply = $false },
		@{ Mode = 'domain-account'; Service = 'S-1-5-21-2-1001'; Apply = $false }
	)) {
		$global:mode = $case.Mode; $global:servicePrincipal = $case.Service; $global:taskPrincipal = $case.Task
		$global:primaryLastSet = (Get-Date).AddDays(-1)
		$global:netCalls = @(); $global:protectedAccounts = @()
		& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1')
		$applied = @($global:netCalls | Where-Object { $_ -match '/maxpwage:' }).Count -gt 0
		Assert-True ($applied -eq $case.Apply) "Unexpected max-age result: $($case | Out-String)"
		Assert-True (@($global:netCalls | Where-Object { $_ -match '/minpwlen:14' }).Count -eq 1) 'Other password policy should still apply when service expiry is unverified.'
	}
	$global:servicePrincipal = $null; $global:taskPrincipal = $null
	foreach ($mode in 'safe', 'primary-error', 'missing-primary-age') {
		$global:mode = $mode
		$global:primaryLastSet = if ($mode -eq 'missing-primary-age') { $null } else { (Get-Date).AddDays(-200) }
		$global:netCalls = @(); $global:protectedAccounts = @()
		& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1')
		if ($mode -eq 'safe') {
			Assert-True ('operator' -in $global:protectedAccounts -and $global:netCalls.Count -eq 2) 'Old primary password must be protected before applying the baseline.'
		} else { Assert-True ($global:netCalls.Count -eq 0) 'Unverified primary protection must block the baseline.' }
	}
	$global:mode = 'safe'; $global:primaryLastSet = (Get-Date).AddDays(-200); $global:netCalls = @(); $global:protectedAccounts = @()
	& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1') -WhatIf
	Assert-True ($global:netCalls.Count -eq 0 -and $global:protectedAccounts.Count -eq 0) 'WhatIf must change neither accounts nor machine policy.'
	Write-Host 'Mocked local-policy expiry safety checks passed.'
} finally {
	$env:TEMP = $oldTemp
	Remove-Item -LiteralPath $global:testRoot -Recurse -Force
}
