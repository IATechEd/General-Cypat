# Read-only collectors with synthetic WMI and registry evidence.
$ErrorActionPreference = 'Stop'
$global:persistenceQueries = @()
function global:Get-CimInstance {
	param($Namespace, $ClassName, $ErrorAction)
	$global:persistenceQueries += "$Namespace/$ClassName"
	if ($global:persistenceFailure) { throw 'denied' }
	if ($ClassName -eq 'CommandLineEventConsumer') { [pscustomobject]@{ Name = 'LegitimateUpdater'; CommandLineTemplate = 'private-secret-marker' } }
	if ($ClassName -eq '__FilterToConsumerBinding') { [pscustomobject]@{ Filter = 'filter-reference'; Consumer = 'consumer-reference' } }
}
function global:Test-Path { param($LiteralPath, $ErrorAction) $LiteralPath -like '*v4tov4*' }
function global:Get-ItemProperty { param($LiteralPath, $ErrorAction) [pscustomobject]@{ '127.0.0.1/2222' = '10.0.0.2/22'; PSPath = $LiteralPath } }
Import-Module (Join-Path $PSScriptRoot '../lib/Persistence.psm1') -Force
$rows = @(Get-PersistenceReview)
if ($rows.Count -ne 3) { throw "Expected consumer, binding and port forwarding; got $($rows.Count)." }
if (($rows.Finding -join '') -match 'private-secret-marker') { throw 'Collector exposed a payload command.' }
if (($rows.Finding -join '') -notmatch '127.0.0.1/2222.*10.0.0.2/22') { throw 'Port forwarding evidence missing.' }
if ($global:persistenceQueries.Count -ne 3) { throw 'Missing a WMI persistence class.' }
$global:persistenceFailure = $true
$rows = @(Get-PersistenceReview)
if (@($rows | Where-Object Area -eq 'Audit coverage').Count -ne 3) { throw 'Unreadable WMI must report incomplete coverage.' }
Write-Host 'Persistence evidence checks passed.'
