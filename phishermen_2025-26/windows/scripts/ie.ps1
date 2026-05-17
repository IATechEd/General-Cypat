function Set-Reg {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = "DWord"
    )
    New-Item -Path $Path -Force | Out-Null
    if ($Type -eq "DWord") {
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    } else {
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
    }
}

Write-Host "`n[*] Disabling Internet Explorer 11..." -ForegroundColor Cyan

$IEPath = "HKLM:\Software\Policies\Microsoft\Internet Explorer\Main"
Set-Reg -Path $IEPath -Name "DisableIE11" -Value 1
Set-Reg -Path $IEPath -Name "DisableIE11Uninstall" -Value 1
Set-Reg -Path $IEPath -Name "DisableLegacyScripting" -Value 1

Write-Host "`n[*] Setting ALL IE zones to HIGH security..." -ForegroundColor Cyan

$Zones = 1..4
foreach ($z in $Zones) {
    Set-Reg -Path "HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\$z" `
            -Name "CurrentLevel" -Value 0x00012000 # High
}

Write-Host "`n[*] Disabling all ActiveX functionality..." -ForegroundColor Cyan

$AXPath = "HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-Reg -Path $AXPath -Name "AllowActiveXFiltering" -Value 1
Set-Reg -Path $AXPath -Name "DisableAX" -Value 1

# Disable all ActiveX prompts & usage (per-zone keys)
foreach ($z in $Zones) {
    $zp = "$AXPath\Zones\$z"

    # Download signed ActiveX controls = Disabled
    Set-Reg -Path $zp -Name "1001" -Value 3    # disable

    # Download unsigned ActiveX = Disabled
    Set-Reg -Path $zp -Name "1004" -Value 3

    # Run ActiveX controls and plugins = Disabled
    Set-Reg -Path $zp -Name "1200" -Value 3

    # Script ActiveX controls marked safe = Disabled
    Set-Reg -Path $zp -Name "1405" -Value 3

    # Automatic prompting for ActiveX = Disabled
    Set-Reg -Path $zp -Name "2200" -Value 3
}

# Remove Browser Helper Objects (BHOs)
Set-Reg -Path "HKLM:\Software\Policies\Microsoft\Internet Explorer\Restrictions" -Name "NoExtensionManagement" -Value 1

Write-Host "`n[*] Disabling legacy scripting (Active Scripting, prompts, META refresh)..." -ForegroundColor Cyan

foreach ($z in $Zones) {
    $zp = "HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\$z"

    # Active scripting → Disabled
    Set-Reg -Path $zp -Name "1400" -Value 3

    # Status bar updates via script → Disabled
    Set-Reg -Path $zp -Name "2102" -Value 3

    # Websites prompting for info via script → Disabled
    Set-Reg -Path $zp -Name "2103" -Value 3

    # Allow META REFRESH → Disabled
    Set-Reg -Path $zp -Name "1608" -Value 3

    # XSS Filter → Enabled
    Set-Reg -Path $zp -Name "1409" -Value 1
}

Write-Host "`n[*] Locking down Add-ons, toolbars, developer tools..." -ForegroundColor Cyan

$AddOnPath = "HKLM:\Software\Policies\Microsoft\Internet Explorer\Restrictions"
Set-Reg -Path $AddOnPath -Name "NoAddOns" -Value 1
Set-Reg -Path $AddOnPath -Name "DisableMinorUpdates" -Value 1
Set-Reg -Path $AddOnPath -Name "NoExtensionManagement" -Value 1
Set-Reg -Path $AddOnPath -Name "NoDevTools" -Value 1

Write-Host "`n[*] Locking homepage and search providers..." -ForegroundColor Cyan

$BrowserPath = "HKLM:\Software\Policies\Microsoft\Internet Explorer\Main"
Set-Reg -Path $BrowserPath -Name "Start Page" -Value "about:blank" -Type String
Set-Reg -Path $BrowserPath -Name "HomePage" -Value "about:blank" -Type String
Set-Reg -Path $BrowserPath -Name "DisableChangingHomePage" -Value 1

$SearchPath = "HKLM:\Software\Policies\Microsoft\Internet Explorer\SearchScope"
Set-Reg -Path $SearchPath -Name "DisableSearchBox" -Value 1
Set-Reg -Path $SearchPath -Name "DoNotAllowCustomize" -Value 1

Write-Host "`n[*] Enabling IE security features (MIME sniffing prevention, lockdown)..." -ForegroundColor Cyan

$IEFeat = "HKLM:\Software\Policies\Microsoft\Internet Explorer\Security"
Set-Reg -Path $IEFeat -Name "MIME_Sniffing_Safety" -Value 1
Set-Reg -Path $IEFeat -Name "BlockUntrustedFonts" -Value 1
Set-Reg -Path $IEFeat -Name "LocalMachine_Lockdown" -Value 1
Set-Reg -Path $IEFeat -Name "CrossDomainRestrictions" -Value 1
Set-Reg -Path $IEFeat -Name "DisableSubFrameNavigation" -Value 1
Set-Reg -Path $IEFeat -Name "DisableTrustedSitesAuthenticationProxy" -Value 1
Set-Reg -Path $IEFeat -Name "DisableCompatibilityView" -Value 1

Write-Host "`n[*] Enabling SmartScreen for IE..." -ForegroundColor Cyan

$SSPath = "HKLM:\Software\Policies\Microsoft\Windows\System"
Set-Reg -Path $SSPath -Name "EnableSmartScreen" -Value 1
Set-Reg -Path $SSPath -Name "ShellSmartScreenLevel" -Value "Block" -Type String

Write-Host "`n=== Internet Explorer Hardening Complete ===" -ForegroundColor Green
