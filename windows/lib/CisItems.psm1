#
# Data-driven registry baseline (cnf/cis-items.psd1). Pure helpers: they read
# and compare, they never write. CisBaseline.ps1 does the prompting and writing.
#

function Get-CisItems {
	param([string]$Path = (Join-Path $PSScriptRoot '..\cnf\cis-items.psd1'))
	$data = Import-PowerShellDataFile -Path $Path
	return @($data.Items)
}

# 'client' = Windows 11 / workstation, 'server' = Server 2022 (any non-workstation).
function Get-CisPlatform {
	param([int]$ProductType = 0)
	if ($ProductType -eq 0) {
		# Unknown (WMI unhealthy) must not be guessed as a workstation: platform-specific
		# rows are then skipped and only 'both' rows are offered.
		try { $ProductType = [int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType } catch { return 'unknown' }
	}
	if ($ProductType -eq 1) { return 'client' }
	return 'server'
}

function Test-CisItemApplicable {
	param(
		[Parameter(Mandatory)]$Item,
		[Parameter(Mandatory)][string]$Platform,
		[string[]]$RequiredServices = @()
	)
	if ($Item.Platform -and $Item.Platform -ne 'both' -and $Item.Platform -ne $Platform) { return $false }
	if ($Item.SkipIfRequired -and (@($RequiredServices) -contains $Item.SkipIfRequired)) { return $false }
	return $true
}

# A missing value is never compliant. Numeric operators need a numeric current
# value; anything that does not parse as a number is treated as non-compliant.
function Test-CisValueCompliant {
	param([Parameter(Mandatory)]$Item, $Current)
	if ($null -eq $Current) { return $false }
	if ($Item.Accept -and (@($Item.Accept | ForEach-Object { "$_" }) -contains "$Current")) { return $true }
	switch ($Item.Op) {
		'bits' { $n = 0L; if (-not [long]::TryParse("$Current", [ref]$n)) { return $false }; return (($n -band [long]$Item.Value) -eq [long]$Item.Value) }
		'>=' { $n = 0L; if (-not [long]::TryParse("$Current", [ref]$n)) { return $false }; return $n -ge [long]$Item.Value }
		'<=' { $n = 0L; if (-not [long]::TryParse("$Current", [ref]$n)) { return $false }; return ($n -ge 0 -and $n -le [long]$Item.Value) }
		'<=!0' { $n = 0L; if (-not [long]::TryParse("$Current", [ref]$n)) { return $false }; return ($n -gt 0 -and $n -le [long]$Item.Value) }
		default { return ("$Current" -ieq "$($Item.Value)") }
	}
}

function Read-CisRegistryKind {
	param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
	if (-not (Test-Path -LiteralPath $Path)) { return $null }
	$key = Get-Item -LiteralPath $Path
	if ($key.GetValueNames() -notcontains $Name) { return $null }
	return $key.GetValueKind($Name).ToString()
}

function Read-CisRegistryValue {
	param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
	if (-not (Test-Path -LiteralPath $Path)) { return $null }
	$key = Get-Item -LiteralPath $Path
	if ($key.GetValueNames() -notcontains $Name) { return $null }
	return $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
}

# Returns only applicable items, each with Current and Compliant added.
function Get-CisItemStatus {
	param(
		[Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items,
		[Parameter(Mandatory)][string]$Platform,
		[string[]]$RequiredServices = @(),
		[scriptblock]$ReadValue = { param($p, $n) Read-CisRegistryValue -Path $p -Name $n },
		[scriptblock]$ReadKind = { param($p, $n) Read-CisRegistryKind -Path $p -Name $n }
	)
	foreach ($item in $Items) {
		if (-not (Test-CisItemApplicable -Item $item -Platform $Platform -RequiredServices $RequiredServices)) { continue }
		$current = & $ReadValue $item.Path $item.Item
		# A value of the wrong registry kind (e.g. string "0" where a DWORD is required) is not compliant.
		$kind = if ($null -ne $current) { & $ReadKind $item.Path $item.Item } else { $null }
		$kindOk = (-not $kind) -or (-not $item.Type) -or ($kind -eq $item.Type)
		[pscustomobject]@{
			Item      = $item
			Current   = $current
			Compliant = ($kindOk -and (Test-CisValueCompliant -Item $item -Current $current))
		}
	}
}

Export-ModuleMember -Function Get-CisItems, Get-CisPlatform, Test-CisItemApplicable, Test-CisValueCompliant, Read-CisRegistryValue, Read-CisRegistryKind, Get-CisItemStatus
