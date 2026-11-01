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
function Assert-Count($Expected, $Actual, $Label) {
 if (@($Actual).Count -ne $Expected) { throw "$Label expected $Expected rows, got $(@($Actual).Count)" }
}
$services = @(
 [pscustomobject]@{ PSChildName='host'; Type=16; ImagePath='%SystemRoot%\System32\cmd.exe /c private-secret-marker' },
 [pscustomobject]@{ PSChildName='signed'; Type=32; ImagePath='C:\Users\Public\signed.exe'; Signature='Valid' },
 [pscustomobject]@{ PSChildName='ambiguous'; Type=16; ImagePath='C:\Program Files\Example\service.exe -run' }
)
$review = @(Get-ServiceCommandReview -Services $services)
Assert-Count 3 $review 'Service positives'
if (($review.Finding -join '') -match 'private-secret-marker') { throw 'Leaked service arguments' }
foreach ($path in '%windir%\System32\svchost.exe -k Group','C:\Windows\System32\normal.exe','"C:\Program Files\Example\service.exe" -run','"C:\Program Files (x86)\Example\service.exe"','cmd.exe') {
 Assert-Count 0 @(Get-ServiceCommandReview -Services @([pscustomobject]@{ Type=16; ImagePath=$path })) "Service negative $path"
}
Assert-Count 0 @(Get-ServiceCommandReview -Services @([pscustomobject]@{ Type=1; ImagePath='cmd.exe /c test' })) 'Driver excluded'
$accounts = @([pscustomobject]@{ Name='Alice'; Enabled=$true; Administrators=$true })
Assert-Count 1 @(Get-HiddenAccountReview -Accounts $accounts -Values @([pscustomobject]@{ Name='Alice'; Kind='DWord'; Value=0 })) 'Hidden account'
foreach ($value in @([pscustomobject]@{ Name='Alice'; Kind='DWord'; Value=1 },[pscustomobject]@{ Name='Missing'; Kind='DWord'; Value=0 },[pscustomobject]@{ Name='Alice'; Kind='String'; Value=0 })) {
 Assert-Count 0 @(Get-HiddenAccountReview -Accounts $accounts -Values @($value)) 'Hidden negative'
}
Assert-Count 0 @(Get-HiddenAccountReview -Accounts $accounts) 'Missing UserList'
$good = [pscustomobject]@{ Path='C:\Windows\System32\sethc.exe'; Status='Valid'; Signer='CN=Microsoft Windows, O=Microsoft Corporation, C=US'; SHA256='abc' }
Assert-Count 0 @(Get-AccessibilityReview -Files @($good) -ShellHashes @('def')) 'Microsoft accessibility'
Assert-Count 1 @(Get-AccessibilityReview -Files @($good) -ShellHashes @('abc')) 'Shell hash collision'
foreach ($bad in @([pscustomobject]@{ Path='utilman.exe'; Status='NotSigned'; Signer=''; SHA256='x' },[pscustomobject]@{ Path='osk.exe'; Status='Valid'; Signer='CN=Other'; SHA256='y' })) {
 Assert-Count 1 @(Get-AccessibilityReview -Files @($bad) -ShellHashes @()) 'Accessibility trust'
}
foreach ($entry in @([pscustomobject]@{ Target='C:\Users\Public\com.dll'; MachineTarget='' },[pscustomobject]@{ Target='C:\Windows\System32\other.dll'; MachineTarget='C:\Windows\System32\original.dll' })) {
 Assert-Count 1 @(Get-ComHijackReview -Entries @($entry)) 'COM positive'
}
Assert-Count 0 @(Get-ComHijackReview -Entries @([pscustomobject]@{ Target='%SystemRoot%\System32\same.dll'; MachineTarget='C:\Windows\System32\same.dll' })) 'COM same target'
Assert-Count 1 @(Get-ComHijackReview -Entries @() -TruncatedHives @('S-1-5-21-test')) 'COM truncation'
foreach ($target in 'ifmon.dll','rasmontr.dll','tcpmon.dll','localspl.dll','usbmon.dll','vmictimeprovider.dll','w32time.dll','%SystemRoot%\System32\example.dll') {
 Assert-Count 0 @(Get-ExtensionDllReview -Entries @([pscustomobject]@{ Name='Default monitor/provider'; Target=$target })) "Default DLL $target"
}
foreach ($target in 'C:\Users\Public\signed.dll','C:\ProgramData\helper.dll','D:\Other\helper.dll','C:\Windows\System32\..\Temp\helper.dll') {
 Assert-Count 1 @(Get-ExtensionDllReview -Entries @([pscustomobject]@{ Name='Review'; Target=$target })) "Extension positive $target"
}
$WhatIfPreference = $true
Assert-Count 3 @(Get-ServiceCommandReview -Services $services) 'WhatIf retains detections'
$WhatIfPreference = $false
# Defender's platform binaries live under ProgramData\Microsoft and must not be reported.
Assert-Count 0 @(Get-ServiceCommandReview -Services @([pscustomobject]@{ Type=16; PSChildName='WinDefend'; ImagePath='"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25090.3009-0\MsMpEng.exe"' })) 'Defender platform service is not reported'
# Other ProgramData locations are still reviewed.
Assert-Count 1 @(Get-ServiceCommandReview -Services @([pscustomobject]@{ Type=16; PSChildName='Odd'; ImagePath='"C:\ProgramData\Odd\svc.exe"' })) 'Non-Microsoft ProgramData service is reported'
Write-Host 'Extended persistence mock checks passed.'
