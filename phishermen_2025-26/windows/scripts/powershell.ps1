
function Set-Reg {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [ValidateSet("DWord","String","MultiString")][string]$Type = "DWord"
    )

    New-Item -Path $Path -Force | Out-Null

    switch ($Type) {
        "DWord"      { New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord       -Force | Out-Null }
        "String"     { New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String      -Force | Out-Null }
        "MultiString"{ New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType MultiString -Force | Out-Null }
    }
}

function Stop-And-DisableService {
    param([string]$Name)

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        try {
            if ($svc.Status -ne 'Stopped') {
                Stop-Service $Name -Force -ErrorAction SilentlyContinue
            }
            Set-Service $Name -StartupType Disabled -ErrorAction SilentlyContinue
            Write-Host "  [-] Disabled service: $Name"
        } catch {
            Write-Host "  [!] Failed to disable $Name : $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

Write-Host "`n=== Misc System Hardening ===" -ForegroundColor Cyan

Write-Host "`n[32.1] Disabling AutoPlay / AutoRun..." -ForegroundColor Cyan

$autoPlay = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
Set-Reg -Path $autoPlay -Name "NoDriveTypeAutoRun" -Value 255
Set-Reg -Path $autoPlay -Name "NoAutorun" -Value 1
Set-Reg -Path $autoPlay -Name "NoAutoPlay" -Value 1
Set-Reg -Path $autoPlay -Name "NoDriveAutoRun" -Value 67108863

Write-Host "`n[32.2] Disabling Remote Assistance..." -ForegroundColor Cyan

$ra = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
Set-Reg -Path $ra -Name "fAllowToGetHelp"   -Value 0
Set-Reg -Path $ra -Name "fAllowUnsolicited" -Value 0

Write-Host "`n[32.3] Disabling Advertising ID..." -ForegroundColor Cyan

$adID = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo"
Set-Reg -Path $adID -Name "DisabledByGroupPolicy" -Value 1

Write-Host "`n[32.4] Disabling CEIP..." -ForegroundColor Cyan

$ceip = "HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows"
Set-Reg -Path $ceip -Name "CEIPEnable" -Value 0

$ceipWU = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
Set-Reg -Path $ceipWU -Name "NoAutoUpdate" -Value 0

Write-Host "`n[32.5] NTP already fully handled - skipping heavy config."

Write-Host "`n[32.6] Disabling Bluetooth..." -ForegroundColor Cyan

Stop-And-DisableService -Name "bthserv"

$bluetooth = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Bluetooth"
Set-Reg -Path $bluetooth -Name "AllowBluetooth" -Value 0

Write-Host "`n[32.7] Disabling Wi-Fi Sense..." -ForegroundColor Cyan

$wifiSense = "HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config"
Set-Reg -Path $wifiSense -Name "AutoConnectAllowedOEM" -Value 0
Set-Reg -Path $wifiSense -Name "WiFiSenseAllowed" -Value 0

Write-Host "`n[32.8] Disabling Xbox services..." -ForegroundColor Cyan

Stop-And-DisableService -Name "XblAuthManager"
Stop-And-DisableService -Name "XblGameSave"
Stop-And-DisableService -Name "XboxGipSvc"
Stop-And-DisableService -Name "XboxNetApiSvc"

Write-Host "`n[32.9] Disabling Microsoft Consumer Experience..." -ForegroundColor Cyan

$consumer = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
Set-Reg -Path $consumer -Name "DisableConsumerFeatures" -Value 1

Write-Host "`n[32.10] Disabling Cloud Clipboard / Clipboard History..." -ForegroundColor Cyan

$clip = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
Set-Reg -Path $clip -Name "AllowClipboardHistory" -Value 0
Set-Reg -Path $clip -Name "AllowCrossDeviceClipboard" -Value 0

Write-Host "`n[32.11] Disabling Automatic Driver Installation..." -ForegroundColor Cyan

$devInstall = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching"
Set-Reg -Path $devInstall -Name "DontSearchWindowsUpdate" -Value 1

Write-Host "`n[32.12] Leaving Windows Script Host ENABLED (per merged policy)" -ForegroundColor Yellow

Write-Host "`n=== Hardening COMPLETE ===" -ForegroundColor Green

Write-Host "`n=== PowerShell Hardening ===" -ForegroundColor Cyan

Write-Host "`n[*] Setting ExecutionPolicy = AllSigned (LocalMachine)..."
try {
    Set-ExecutionPolicy -ExecutionPolicy AllSigned -Scope LocalMachine -Force -ErrorAction Stop
    Write-Host "  [+] ExecutionPolicy set to AllSigned."
} catch {
    Write-Host "  [!] Failed to set ExecutionPolicy: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "`n[*] Enabling Script Block Logging..."

$sbPath = "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
Set-Reg -Path $sbPath -Name "EnableScriptBlockLogging" -Value 1

Write-Host "  [+] Script Block Logging enabled."

Write-Host "`n[*] Enabling Module Logging..."

$modPath = "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
Set-Reg -Path $modPath -Name "EnableModuleLogging" -Value 1

$modNamesPath = "$modPath\ModuleNames"
Set-Reg -Path $modNamesPath -Name "*" -Value "*" -Type "String"

Write-Host "  [+] Module Logging enabled for all modules."

Write-Host "`n[*] Enabling PowerShell Transcription..."

$transPath = "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\Transcription"
Set-Reg -Path $transPath -Name "EnableTranscripting" -Value 1
Set-Reg -Path $transPath -Name "OutputDirectory" -Value "C:\PS_Transcripts" -Type "String"

New-Item -Path "C:\PS_Transcripts" -ItemType Directory -Force | Out-Null

Write-Host "  [+] Transcription → C:\PS_Transcripts"

Write-Host "`n[*] Disabling PowerShell v2..."

try {
    Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2     -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Write-Host "  [+] PowerShell v2 disabled."
} catch {
    Write-Host "  [!] PSv2 not present."
}

Write-Host "`n[*] Blocking PowerShell Web Access / PSRemoting..."

try {
    Disable-PSRemoting -Force -ErrorAction SilentlyContinue
    Write-Host "  [+] PSRemoting disabled."
} catch {
    Write-Host "  [!] Disable-PSRemoting failed or unavailable."
}

try {
    Remove-WindowsFeature WindowsPowerShellWebAccess -ErrorAction SilentlyContinue | Out-Null
    Write-Host "  [+] WindowsPowerShellWebAccess removed (if existed)."
} catch {
    Write-Host "  [!] Remove-WindowsFeature unavailable (client OS)."
}

Write-Host "`n[*] Constrained Language Mode NOT enforced." -ForegroundColor Yellow

Write-Host "`n=== FULL COMBINED HARDENING COMPLETE ===" -ForegroundColor Green
