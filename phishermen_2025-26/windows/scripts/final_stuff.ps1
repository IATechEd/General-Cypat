# ============================================================
# Helper Functions
# ============================================================

function Ensure-ServiceDisabled {
    param([string]$svc)

    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s) {
        if ($s.StartType -ne 'Disabled' -or $s.Status -ne 'Stopped') {
            Write-Host "  [-] Disabling service: $svc"
            Stop-Service $svc -Force -ErrorAction SilentlyContinue
            Set-Service $svc -StartupType Disabled -ErrorAction SilentlyContinue
        } else {
            Write-Host "  [OK] $svc already disabled"
        }
    }
}

function Ensure-LocalUserDisabled {
    param([string]$name)

    $u = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
    if ($u) {
        if (-not $u.Enabled) {
            Write-Host "  [OK] $name already disabled"
        } else {
            Write-Host "  [-] Disabling user: $name"
            Disable-LocalUser -Name $name
        }
    }
}

function Ensure-RegistryValue {
    param(
        [string]$Path,
        [string]$Name,
        [string]$Type = "DWord",
        $Value
    )

    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }

    $current = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($current -ne $Value) {
        Write-Host "  [-] Fixing registry: $Path\$Name"
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    } else {
        Write-Host "  [OK] Registry OK: $Path\$Name"
    }
}


# ============================================================
# 33.2 - SERVICES (verification)
# ============================================================

Write-Host "`n[33.2] Services..." -ForegroundColor Cyan

$svcList = @(
  "RemoteRegistry",
  "TermService",
  "SNMP",
  "SNMPTRAP",
  "TlntSvr",
  "W3SVC",
  "FTPSVC",
  "Spooler"
)

foreach ($svc in $svcList) {
    Ensure-ServiceDisabled $svc
}

# Remove lingering remote-control software if still installed
$remoteKill = @("TeamViewer","AnyDesk","VNC","uvnc","tvnviewer","GoToAssist","AeroAdmin")
foreach ($app in $remoteKill) {
    $found = Get-WmiObject -Class Win32_Product -Filter "Name LIKE '%$app%'" -ErrorAction SilentlyContinue
    if ($found) {
        Write-Host "  [-] Uninstalling $($found.Name)"
        $found.Uninstall() | Out-Null
    }
}


# ============================================================
# 33.3 - FIREWALL CHECKS
# ============================================================

Write-Host "`n[33.3] Firewall..." -ForegroundColor Cyan

Set-NetFirewallProfile -Profile Domain,Public,Private `
    -Enabled True `
    -DefaultInboundAction Block `
    -DefaultOutboundAction Allow `
    -AllowUnicastResponseToMulticast False

# Disable all RDP rules unless explicitly needed
Get-NetFirewallRule -DisplayName "*Remote Desktop*" | Disable-NetFirewallRule | Out-Null


# ============================================================
# 33.4 - SHARING
# ============================================================

Write-Host "`n[33.4] Sharing..." -ForegroundColor Cyan

# Network Discovery OFF
Ensure-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" `
                      -Name "EnableMulticast" -Value 0

# File/Printer Sharing OFF
Set-NetFirewallRule -Group "File And Printer Sharing" -Enabled False -ErrorAction SilentlyContinue

# Public Folder Sharing OFF via Registry
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Network\Sharing" `
    -Name "SharingWizardOn" -Value 0


# ============================================================
# 33.5 - WINDOWS UPDATE CHECKS
# ============================================================

Write-Host "`n[33.5] Windows Update..." -ForegroundColor Cyan

sc config wuauserv start= auto | Out-Null
sc config bits start= auto | Out-Null

# Defender signature update
try {
    Start-Process "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" `
        -ArgumentList "-SignatureUpdate" -Wait
} catch {}


# ============================================================
# 33.6 - BROWSER HARDENING (Edge/Chrome/Firefox)
# ============================================================

Write-Host "`n[33.6] Browser Hardening..." -ForegroundColor Cyan

# Edge SmartScreen
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" `
    -Name "SmartScreenEnabled" -Value 1

# Chrome Password Manager off
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" `
    -Name "PasswordManagerEnabled" -Value 0

# Firefox tracking protection set strict
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox" `
    -Name "TrackingProtection" -Value 1


# ============================================================
# 33.7 - STARTUP & AUTORUNS CHECKS
# ============================================================

Write-Host "`n[33.7] Startup & Autoruns..." -ForegroundColor Cyan

$startupPaths = @(
 "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
 "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($path in $startupPaths) {
    Get-ChildItem -Path $path -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ne "desktop.ini" } |
        ForEach-Object {
            Write-Host "  [-] Removing startup item: $($_.FullName)"
            Remove-Item $_.FullName -Force
        }
}


# ============================================================
# 33.8 - POWERSHELL SECURITY
# ============================================================

Write-Host "`n[33.8] PowerShell Security..." -ForegroundColor Cyan

Set-ExecutionPolicy AllSigned -Force

Ensure-RegistryValue -Path "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
    -Name "EnableScriptBlockLogging" -Value 1

Ensure-RegistryValue -Path "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging" `
    -Name "EnableModuleLogging" -Value 1

Ensure-RegistryValue -Path "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\Transcription" `
    -Name "EnableTranscripting" -Value 1

# WinRM disabled
try {
    Stop-Service winrm -Force -ErrorAction SilentlyContinue
    Set-Service winrm -StartupType Disabled -ErrorAction SilentlyContinue
} catch {}


# ============================================================
# 33.9 - LOG RETENTION CHECK
# ============================================================

Write-Host "`n[33.9] Log Retention..." -ForegroundColor Cyan

# Increase log sizes (if not already done)
wevtutil sl Security /ms:4294967296
wevtutil sl Application /ms:2147483648
wevtutil sl System /ms:2147483648


# ============================================================
# 33.10 - MISC
# ============================================================

Write-Host "`n[33.10] Misc..." -ForegroundColor Cyan

# Disable Cortana
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" `
    -Name "AllowCortana" -Value 0

# Disable Windows Store
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore" `
    -Name "RemoveWindowsStore" -Value 1

# Disable Bluetooth (if not done already)
Ensure-ServiceDisabled "bthserv"

# Disable consumer experience
Ensure-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent" `
    -Name "DisableConsumerFeatures" -Value 1

Write-Host "`n=== Hardened & Verified ===" -ForegroundColor Green
