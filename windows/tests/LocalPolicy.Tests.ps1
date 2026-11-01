function global:Get-ServiceInventory { [CmdletBinding()] param() Get-CimInstance -ClassName ServiceMock @PSBoundParameters }
# Mocked policy-flow regression tests; no Windows policy or accounts are changed.
# Run with: pwsh -NoProfile -File tests/LocalPolicy.Tests.ps1
$ErrorActionPreference = 'Stop'
function global:Write-Log { param($Level, $Message) $global:messages += $Message }
function Backup-CategoryState { param($Category) $global:testRoot }
function Get-ScenarioReadmeText { param([switch]$NoOpen) $null }
function global:Get-ItemProperty { param($Path, $LiteralPath, $Name) if ($LiteralPath -eq 'HKLM:\SYSTEM\CurrentControlSet\Services\Example' -and $Name -eq 'Type') { return [pscustomobject]@{ Type = 0x40 } }; [pscustomobject]@{ DefaultUserName = 'operator' } }
function global:Get-LocalUser {
	[CmdletBinding()] param($Name)
	if ($Name -eq 'operator') { [pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-1000' }; PasswordLastSet = $global:primaryLastSet } }
	if ($Name -eq 'worker') { [pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-1001' } } }
}
function global:Get-CimInstance {
	[CmdletBinding()] param($ClassName, $Filter, $OperationTimeoutSec)
	switch ($ClassName) {
		Win32_ComputerSystem { [pscustomobject]@{ PartOfDomain = $false; DomainRole = 0 } }
		ServiceMock {
            if ($global:mode -eq 'relaxed') {
                [pscustomobject]@{ Name = 'Example_ab12'; StartName = '' }
                [pscustomobject]@{ Name = 'Virtual'; StartName = 'NT SERVICE\Example' }
            }
			if ($global:mode -eq 'service-error') { Write-Error 'Service enumeration denied' }
			if ($global:servicePrincipal) { [pscustomobject]@{ StartName = $global:servicePrincipal } }
			if ($global:mode -in @('blank-service', 'both-gaps')) { [pscustomobject]@{ StartName = '' } }
		}
		Win32_UserAccount {
			$global:identityQueries++
			if ($global:mode -eq 'expiry-error') { Write-Error 'Expiry query failed' }
			if ($global:mode -eq 'missing-account' -or $Filter -notmatch "^SID='S-1-5-21-1-1001'$") { return }
			[pscustomobject]@{ SID = 'S-1-5-21-1-1001'; LocalAccount = ($global:mode -ne 'domain-account'); PasswordExpires = $(if ($global:mode -eq 'unknown-expiry') { $null } else { $global:mode -eq 'expiring' }) }
		}
	}
}
function global:Get-ScheduledTask {
	[CmdletBinding()] param()
	if ($global:mode -eq 'relaxed') { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = ''; GroupId = 'Users'; LogonType = 'Group' } } }
	if ($global:mode -eq 'task-error') { Write-Error 'Task enumeration denied' }
	if ($global:taskPrincipal) { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $global:taskPrincipal; LogonType = $global:taskLogonType; GroupId = $global:taskGroupId } } }
	if ($global:mode -in @('group-task', 'both-gaps')) { [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = ''; GroupId = 'S-1-5-32-545' } } }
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
Import-Module (Join-Path $PSScriptRoot '../lib/IdentityDiscovery.psm1') -Force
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
        @{ Mode = 'relaxed'; Apply = $true },
        @{ Mode = 'relaxed'; Service = 'missing-worker'; Apply = $false },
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
	$global:mode = 'both-gaps'; $global:messages = @(); $global:netCalls = @()
	& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1')
	Assert-True (@($global:messages | Where-Object { $_ -like 'Service identities unavailable: 1*' }).Count -eq 1) 'Missing service count must be reported.'
	Assert-True (@($global:messages | Where-Object { $_ -like 'Tasks with unverified individual identities: 1*' }).Count -eq 1) 'Missing task count must be reported.'
	Assert-True (-not ($global:netCalls -match '/maxpwage:')) 'Incomplete identity discovery must block maximum password age.'
	foreach ($groupCase in @(@{ Logon = 'Group'; Group = $null }, @{ Logon = 4; Group = $null }, @{ Logon = 'Interactive'; Group = 'S-1-5-32-545' })) {
		$global:mode = 'safe'; $global:taskPrincipal = 'S-1-5-32-545'; $global:taskLogonType = $groupCase.Logon; $global:taskGroupId = $groupCase.Group; $global:netCalls = @()
		& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1')
		Assert-True (-not ($global:netCalls -match '/maxpwage:')) 'Group or conflicting task fields must block maximum password age.'
	}
	foreach ($principal in 'S-1-5-32-545', 'S-1-5-21-1-9999') {
		$global:mode = 'safe'; $global:taskPrincipal = $principal; $global:taskLogonType = 'Interactive'; $global:taskGroupId = $null; $global:netCalls = @()
		& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1')
		Assert-True (-not ($global:netCalls -match '/maxpwage:')) 'Group and orphan SIDs must block maximum password age.'
	}
	$global:mode = 'safe'; $global:servicePrincipal = 'S-1-5-21-1-1001'; $global:taskPrincipal = $global:servicePrincipal; $global:taskLogonType = 'Interactive'; $global:taskGroupId = $null; $global:identityQueries = 0; $global:netCalls = @(); $global:primaryLastSet = (Get-Date).AddDays(-200)
	& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1')
	Assert-True ($global:identityQueries -eq 2 -and $global:netCalls -match '/maxpwage:') 'Shared identity needs one type lookup and one expiry lookup.'
	$global:servicePrincipal = $null
	$global:taskPrincipal = $null; $global:taskLogonType = $null; $global:taskGroupId = $null
	$global:mode = 'safe'; $global:primaryLastSet = (Get-Date).AddDays(-200); $global:netCalls = @(); $global:protectedAccounts = @()
	& (Join-Path $PSScriptRoot '../scripts/local-policy/LocalPolicy.ps1') -WhatIf
	Assert-True ($global:netCalls.Count -eq 0 -and $global:protectedAccounts.Count -eq 0) 'WhatIf must change neither accounts nor machine policy.'
	Write-Host 'Mocked local-policy expiry safety checks passed.'
} finally {
	$env:TEMP = $oldTemp
	Remove-Item -LiteralPath $global:testRoot -Recurse -Force
}
