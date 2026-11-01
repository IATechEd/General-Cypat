# Mocked behavior checks; no services, registry, or firewall are modified.
# Run with Windows PowerShell 5.1 or pwsh -NoProfile -File tests/RequiredServices.Tests.ps1
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../lib/Readme.psm1') -Force
function Assert-True($Value, $Message) { if (-not $Value) { throw $Message } }
function Write-Log { param($Level, $Message) }
function Backup-CategoryState { param($Category) return 'snapshot' }
function Test-DryRun { return $global:dryRun }
function Get-ScenarioReadmeText { param([switch]$NoOpen) return $global:readme }
function Confirm-Action { param($Question) $global:questions += $Question; return $global:approve }
function Get-Service { param($Name) if ($Name -and $global:serviceStates.ContainsKey($Name)) { return $global:serviceStates[$Name] } }
function Set-Service { [CmdletBinding()] param($Name, $StartupType) $global:changes += "set:$Name" }
function Repair-ServiceObjectDangerousRights { [CmdletBinding()] param([switch]$WhatIf) }
function Start-Service { param($Name) $global:changes += "start:$Name" }
function Stop-ServiceBounded { param($Name) $global:changes += "stop:$Name"; return -not $global:stopFails }
function Start-Sleep { param($Seconds) }
function Get-NetTCPConnection { param($State, $LocalPort) }
function Set-RegistryValue { param($Path, $Name, $Value, $Type, $SnapshotDir) $global:writes += [pscustomobject]@{ Path=$Path; Name=$Name; Value=$Value } }
function Get-ChildItem {
    param($Path)
    if ($Path -eq 'HKLM:\SYSTEM\CurrentControlSet\Services') {
        $item = [pscustomobject]@{ PSChildName='wuauserv'; PSPath='HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv' }
        $item | Add-Member ScriptMethod GetValue { param($Name, $Default, $Options) return 'C:\Program Files\Update\update.exe -service' }
        return $item
    }
}
function Test-Path { param($LiteralPath, $Path, $PathType) return $true }
$services = Join-Path $PSScriptRoot '../scripts/services/Services.ps1'
$global:dryRun=$false; $global:approve=$false; $global:readme=''
foreach ($fromReadme in @($false, $true)) {
    foreach ($type in @('Disabled', 'Manual', 'Automatic')) {
        foreach ($status in @('Stopped', 'Running')) {
            $Scenario=@{ NoUpdates=(-not $fromReadme); CriticalServices=@('wuauserv'); RdpRequired=$false }
            $global:readme = if ($fromReadme) { 'Do not update Windows.' } else { '' }
            $global:serviceStates=@{ wuauserv=[pscustomobject]@{ StartType=$type; Status=$status }; MSiSCSI=$null }
            $global:changes=@(); $global:writes=@(); $global:questions=@()
            & $services
            Assert-True ($global:changes.Count -eq 0) "Update opt-out must preserve $type/$status (README=$fromReadme)"
            Assert-True (@($global:writes | Where-Object { $_.Name -eq 'ImagePath' }).Count -eq 0) 'Update opt-out must preserve ImagePath'
        }
    }
}
$Scenario=@{ NoUpdates=$false; CriticalServices=@(); RdpRequired=$false }
$global:serviceStates=@{ wuauserv=[pscustomobject]@{ StartType='Disabled'; Status='Stopped' }; MSiSCSI=$null }
$global:readme=''; $global:changes=@(); $global:writes=@()
& $services
Assert-True ('set:wuauserv' -in $global:changes -and 'start:wuauserv' -in $global:changes) 'Updates should recover when permitted'
Assert-True (@($global:writes | Where-Object Name -eq 'ImagePath').Count -eq 1) 'Permitted update path should still be quoted'
$global:serviceStates=@{ wuauserv=$null; MSiSCSI=[pscustomobject]@{ StartType='Automatic'; Status='Running' } }
foreach ($mode in @('critical','readme','decline','approve')) {
    $Scenario.CriticalServices=@(); $global:readme=''; $global:approve=$true
    if ($mode -eq 'critical') { $Scenario.CriticalServices=@('MSiSCSI') }
    if ($mode -eq 'readme') { $global:readme='The iSCSI network storage must remain available.' }
    if ($mode -eq 'decline') { $global:approve=$false }
    $global:changes=@(); $global:questions=@()
    & $services
    Assert-True (('set:MSiSCSI' -in $global:changes) -eq ($mode -eq 'approve')) "iSCSI protection: $mode"
    if ($mode -in @('critical','readme')) { Assert-True ($global:questions.Count -eq 0) 'Required iSCSI must not be offered for disabling' }
    else { Assert-True (($global:questions -join ' ') -match 'MSiSCSI') 'Non-required iSCSI must be asked about' }
}

# Connection sharing and device discovery can be scenario dependencies.
foreach ($case in @(
    @{ Name='SharedAccess'; Readme='Internet Connection Sharing is required.' },
    @{ Name='SSDPSRV'; Readme='Network discovery must remain available.' },
    @{ Name='upnphost'; Readme='The UPnP service is required.' },
    @{ Name='BTAGService'; Readme='Bluetooth audio is required.' },
    @{ Name='RasAuto'; Readme='VPN access is required.' },
    @{ Name='WMPNetworkSvc'; Readme='Media streaming is required.' }
)) {
    foreach ($mode in @('critical','readme','decline','approve')) {
        $Scenario=@{ NoUpdates=$false; CriticalServices=@(); RdpRequired=$false }
        $global:readme=''; $global:approve=$true
        if ($mode -eq 'critical') { $Scenario.CriticalServices=@($case.Name) }
        if ($mode -eq 'readme') { $global:readme=$case.Readme }
        if ($mode -eq 'decline') { $global:approve=$false }
        $global:serviceStates=@{ wuauserv=$null }; $global:serviceStates[$case.Name]=[pscustomobject]@{ StartType='Automatic'; Status='Running' }
        $global:changes=@(); $global:questions=@(); $global:writes=@()
        & $services
        Assert-True (("set:$($case.Name)" -in $global:changes) -eq ($mode -eq 'approve')) "$($case.Name) protection: $mode"
        if ($mode -in @('critical','readme')) { Assert-True ($global:questions.Count -eq 0) "Required $($case.Name) must not be offered." }
        else { Assert-True (($global:questions -join ' ') -match $case.Name) "$($case.Name) must be confirmed before disabling." }
    }
}

# Failed stops leave startup configuration unchanged, even after approval.
$Scenario=@{ NoUpdates=$false; CriticalServices=@(); RdpRequired=$false }
$global:serviceStates=@{ wuauserv=$null; SharedAccess=[pscustomobject]@{ StartType='Automatic'; Status='Running' } }
$global:readme=''; $global:approve=$true; $global:stopFails=$true; $global:changes=@(); $global:questions=@(); $global:writes=@()
& $services
Assert-True ('stop:SharedAccess' -in $global:changes -and 'set:SharedAccess' -notin $global:changes) 'Failed stop must not disable service startup.'
$global:stopFails=$false; $global:changes=@(); $global:questions=@()
& $services -WhatIf
Assert-True ($global:changes.Count -eq 0) 'Preview must not stop or disable role services.'

$Scenario=@{ NoUpdates=$false; CriticalServices=@('mpssvc','BFE'); RdpRequired=$false }
$global:serviceStates=@{ mpssvc=[pscustomobject]@{ StartType='Disabled'; Status='Stopped' }; BFE=[pscustomobject]@{ StartType='Disabled'; Status='Stopped' } }
$global:changes=@(); $global:questions=@(); $global:readme=''
& $services
Assert-True ($global:changes.Count -eq 0) 'Services must not bypass firewall access checks, even for critical firewall services.'

# Execute the real policy preparation/application block, excluding unrelated
# boot and exploit-mitigation actions that require a Windows host.
$adminText = Get-Content (Join-Path $PSScriptRoot '../scripts/admin-templates/AdminTemplates.ps1') -Raw
$adminPolicies = [scriptblock]::Create($adminText.Substring(0, $adminText.IndexOf('# Keyboard-triggered')))
foreach ($mode in @('critical','readme','ordinary')) {
    $Scenario=@{ CriticalServices=@() }; $global:readme=''
    if ($mode -eq 'critical') { $Scenario.CriticalServices=@('Spooler') }
    if ($mode -eq 'readme') { $global:readme='Keep printing available.' }
    $global:writes=@(); & $adminPolicies
    Assert-True ((@($global:writes | Where-Object Name -eq 'RegisterSpoolerRemoteRpcEndPoint').Count -eq 1) -eq ($mode -eq 'ordinary')) "Spooler RPC protection: $mode"
    Assert-True (@($global:writes | Where-Object Name -eq 'RestrictDriverInstallationToAdministrators').Count -eq 1) 'Printer driver hardening must remain'
}

function Enable-RequiredService { param($Name) }
$global:serviceStates = @{ BFE = [pscustomobject]@{ StartType = 'Automatic'; Status = 'Running' }; mpssvc = [pscustomobject]@{ StartType = 'Automatic'; Status = 'Running' } }
function global:Get-ServiceInventory { param($ClassName, $Filter, $OperationTimeoutSec) if (-not $global:missingService) { [pscustomobject]@{ PathName=$global:commandLine } } }
function Test-Path { param($LiteralPath, $Path, $PathType) return $LiteralPath -in $global:files }
function New-NetFirewallRule {
    [CmdletBinding()] param($Name, $DisplayName, $Direction, $Program, $Action, $Enabled, $Profile, $PolicyStore)
    if ($global:creationFails) { Write-Error 'Mock creation failure'; return }
    $global:events += 'allow'; $global:allowedProgram=$Program
    $global:activeRule=[pscustomobject]@{ Name=$Name; DisplayName=$DisplayName; Enabled=$Enabled; Action=$Action; Direction=$Direction; Profile=$Profile; Program=$Program }
}
function Get-NetFirewallRule {
    [CmdletBinding()] param($PolicyStore, $Name, $Direction, $Enabled, $Action, $DisplayName)
    if ($Action -eq 'Block') { return $global:blockRules }
    if ($PolicyStore -eq 'ActiveStore' -and -not $Name -and -not $Action) { return @($global:activeRule) + @($global:blockRules) }
    if ($DisplayName) { return @($global:activeRule) + @($global:previousRules) }
    if (-not $global:inactiveRule) { return $global:activeRule }
}
function Get-NetFirewallApplicationFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $PolicyStore) process { if ($PolicyStore) { foreach ($rule in $global:blockRules) { [pscustomobject]@{ InstanceID=$rule.Name; Program=$rule.Program } } } else { [pscustomobject]@{ Program=$InputObject.Program } } } }
function Get-NetFirewallProfile { [CmdletBinding()] param($PolicyStore) foreach ($profile in 'Domain','Private','Public') { [pscustomobject]@{ Name=$profile; Enabled=$global:profilesEnabled; AllowLocalFirewallRules=$global:localRules; AllowInboundRules='True' } } }
$global:profilesEnabled = $null
function Remove-NetFirewallRule { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { $global:removedRules += $InputObject.Name; $global:events += 'remove' } }
function Set-NetFirewallProfile { param($Profile, $Enabled, $DefaultInboundAction, $DefaultOutboundAction, $NotifyOnListen, $LogBlocked, $LogAllowed, $LogMaxSizeKilobytes, $LogFileName) $global:events += 'profile' }
$firewall=Join-Path $PSScriptRoot '../scripts/firewall/Firewall.ps1'
$Scenario=@{ CriticalServices=@('ThirdParty'); RdpRequired=$false }
$global:creationFails=$false; $global:missingService=$false; $global:inactiveRule=$false
$global:localRules='True'; $global:blockRules=@(); $global:dryRun=$false; $global:previousRules=@(); $global:removedRules=@()
$exe='C:\Program Files\Vendor App\server.exe'
$env:CYPAT_TEST_SERVICE_ROOT='C:\Program Files\Vendor App'
foreach ($command in @(('"'+$exe+'" --port 443'), ($exe+' --config "C:\Config Files\app.ini"'), '"%CYPAT_TEST_SERVICE_ROOT%\server.exe" -run', '%CYPAT_TEST_SERVICE_ROOT%\server.exe -run')) {
    $global:files=@($exe); $global:commandLine=$command; $global:events=@()
    & $firewall
    Assert-True ($global:allowedProgram -eq $exe) "Correct executable resolution: $command"
    Assert-True (($global:events -join ',') -eq 'allow,profile,profile,profile,profile') 'Required allow must precede every profile mutation'
}
foreach ($failure in @('missingFile','ambiguous','malformed','relative','missingService','creation','inactive','policy','block','svchost')) {
    $global:files=@($exe); $global:commandLine=$exe+' -run'; $global:events=@()
    $global:missingService=$false; $global:creationFails=$false; $global:inactiveRule=$false; $global:localRules='True'; $global:blockRules=@()
    switch ($failure) {
        'missingFile' { $global:files=@() }
        'ambiguous' { $global:files+= 'C:\Program.exe' }
        'malformed' { $global:commandLine='"C:\Program Files\Vendor App\server.exe -run' }
        'relative' { $global:commandLine='server.exe -run'; $global:files=@('server.exe') }
        'missingService' { $global:missingService=$true }
        'creation' { $global:creationFails=$true }
        'inactive' { $global:inactiveRule=$true }
        'policy' { $global:localRules='False' }
        'block' { $global:blockRules=@([pscustomobject]@{ Name='blocking'; Program='Any'; Direction='Inbound'; Enabled='True'; Action='Block' }) }
        'svchost' { $global:commandLine='C:\Windows\System32\svchost.exe -k test'; $global:files=@('C:\Windows\System32\svchost.exe') }
    }
    $failed=$false
    try { & $firewall } catch { $failed=$true }
    Assert-True $failed "Required-access failure must terminate: $failure"
    Assert-True ('profile' -notin $global:events) "Required-access failure must preserve profiles: $failure"
}
$global:missingService=$false; $global:creationFails=$false; $global:inactiveRule=$false; $global:localRules='True'; $global:blockRules=@()
$global:files=@($exe); $global:commandLine='"'+$exe+'" -run'; $global:events=@()
$global:previousRules=@([pscustomobject]@{ Name='Cypat-RequiredService-previous' }, [pscustomobject]@{ Name='operator-rule' })
& $firewall
Assert-True (($global:events -join ',') -eq 'allow,remove,profile,profile,profile,profile') 'Replace generated rules only after effective replacement is verified'
Assert-True (($global:removedRules -join ',') -eq 'Cypat-RequiredService-previous') 'Preserve unrelated rules with the same display name'
$global:previousRules=@()
$global:files=@($exe); $global:commandLine='"'+$exe+'" -run'; $global:events=@()
& $firewall -WhatIf
Assert-True ($global:events.Count -eq 0) 'WhatIf must not mutate rules or profiles'
$global:dryRun=$true; & $firewall
Assert-True ($global:events.Count -eq 0) 'DryRun must not mutate rules or profiles'
Remove-Item Env:CYPAT_TEST_SERVICE_ROOT
Write-Host 'Required-service safety checks passed.'

# Built-in rules must be effective before firewall activation, even when the
# firewall service would otherwise be recovered from a disabled state.
function Enable-RequiredService { param($Name) $global:events += 'activate' }
function Get-NetFirewallRule {
    [CmdletBinding()] param($PolicyStore, $Name, $Direction, $Enabled, $Action, $DisplayName, $Group, $DisplayGroup)
    if ($Action -eq 'Block') { return $global:blockRules }
    if ($PolicyStore -eq 'ActiveStore' -and -not $Name) { return @($global:blockRules) }
    if ($PolicyStore -eq 'ActiveStore' -and $global:inactiveRule) { return }
    [pscustomobject]@{ Name='built-in-rule'; Enabled='True'; Action='Allow'; Direction='Inbound' }
}
$global:dryRun=$false
foreach ($critical in 'LanmanServer', 'TermService') {
    $Scenario=@{ CriticalServices=@($critical); RdpRequired=$false }
    foreach ($failure in 'inactive','policy','block','none') {
        $global:inactiveRule=$failure -eq 'inactive'; $global:localRules=if ($failure -eq 'policy') {'False'} else {'True'}
        $global:blockRules=if ($failure -eq 'block') { @([pscustomobject]@{ Name='blocking'; Direction='Inbound'; Enabled='True'; Action='Block' }) } else { @() }
        $global:events=@(); $failed=$false
        try { & $firewall } catch { $failed=$true }
        Assert-True ($failed -eq ($failure -ne 'none')) "Built-in $critical access check: $failure"
        if ($failure -ne 'none') { Assert-True ($global:events.Count -eq 0) 'Unsafe required access must not activate firewall or change profiles.' }
        else { Assert-True (($global:events -join ',') -eq 'activate,profile,profile,profile,profile') 'Activation must follow successful required-access checks.' }
    }
}
# A block rule that already applies on ENABLED profiles (e.g. a GPO rule blocking RDP) is reported, not fatal;
# the same block on a profile that is currently OFF still stops the run.
$Scenario=@{ CriticalServices=@('LanmanServer'); RdpRequired=$false }
$global:inactiveRule=$false; $global:localRules='True'
$global:blockRules=@([pscustomobject]@{ Name='gpo-rdp-block'; Direction='Inbound'; Enabled='True'; Action='Block'; Profile='Any' })
$global:profilesEnabled='True'; $global:events=@(); $failedEnabled=$false
try { & $firewall } catch { $failedEnabled=$true }
Assert-True (-not $failedEnabled) 'A block that already applies on enabled profiles must not stop the firewall run.'
Assert-True (($global:events -join ',') -eq 'activate,profile,profile,profile,profile') 'The run must continue to activation when blocks are already in effect.'
$global:profilesEnabled=$null; $global:events=@(); $failedOff=$false
try { & $firewall } catch { $failedOff=$true }
Assert-True $failedOff 'A block on a profile that is currently off must still stop the run.'
$global:blockRules=@(); $global:profilesEnabled=$null
# Firewall service planted as Disabled/Stopped: a real run must fail clearly (not guess), a preview must report and change nothing.
$global:serviceStates = @{ BFE = [pscustomobject]@{ StartType = 'Automatic'; Status = 'Running' }; mpssvc = [pscustomobject]@{ StartType = 'Disabled'; Status = 'Stopped' } }
$global:dryRun = $false; $global:events = @(); $global:changes = @()
$stoppedFailed = $false; try { & $firewall } catch { $stoppedFailed = $_.Exception.Message -match 'not running' }
Assert-True $stoppedFailed 'A stopped firewall service that cannot be started must fail the real run with a clear message.'
$global:dryRun = $true; $global:events = @()
& $firewall -WhatIf
Assert-True ($global:events.Count -eq 0 -and $global:changes.Count -eq 0) 'A preview with the firewall service down must change nothing.'
$global:dryRun = $false
$global:serviceStates = @{ BFE = [pscustomobject]@{ StartType = 'Automatic'; Status = 'Running' }; mpssvc = [pscustomobject]@{ StartType = 'Automatic'; Status = 'Running' } }
Write-Host 'Built-in firewall activation checks passed.'
