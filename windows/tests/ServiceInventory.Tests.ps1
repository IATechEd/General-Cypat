$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot/../lib/Common.psm1" -Force
& (Get-Module Common) {
    function Read-ServiceRegistry {
        param($Name)
        @(
            [pscustomobject]@{Name='Normal'; Type=16; Start=2; ObjectName=$null; DisplayName='Normal'; ImagePath='%SystemRoot%\normal.exe'}
            [pscustomobject]@{Name='Template'; Type=96; Start=3; ObjectName='ignored'; DisplayName='Template'; ImagePath='template.exe'}
            [pscustomobject]@{Name='Driver'; Type=1; Start=4; ObjectName=$null; DisplayName='Driver'; ImagePath='driver.sys'}
            [pscustomobject]@{Name='Off'; Type=32; Start=4; ObjectName='worker'; DisplayName='@resource,-1'; ImagePath='off.exe'}
        ) | Where-Object { -not $Name -or $_.Name -eq $Name }
    }
    function Read-ServiceControllers {
        param($Name)
        @([pscustomobject]@{Name='Template_ab12'; DisplayName='Instance'},[pscustomobject]@{Name='Off'; DisplayName='Resolved'}) |
            Where-Object { -not $Name -or $_.Name -eq $Name }
    }
    $all = @(Get-ServiceInventory)
    if ($all.Count -ne 3) { throw 'Driver/template exclusion or instance synthesis failed' }
    $normal = Get-ServiceInventory -Name Normal
    if ($normal.StartName -ne 'LocalSystem' -or $normal.StartMode -ne 'Auto' -or $normal.PathName -ne '%SystemRoot%\normal.exe') { throw 'Normal mapping failed' }
    $instance = Get-ServiceInventory -Name Template_ab12
    if ($instance.StartName -ne '' -or $instance.StartMode -ne 'Manual') { throw 'Instance mapping failed' }
    $off = Get-ServiceInventory -Name Off
    if ($off.DisplayName -ne 'Resolved' -or $off.StartMode -ne 'Disabled' -or $off.StartName -ne 'worker') { throw 'Disabled/resource mapping failed' }
}
Write-Host 'Service inventory checks passed.'
