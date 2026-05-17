

Write-Host "=== Service Hardening ===" -ForegroundColor Cyan

# ------------------ Helpers ------------------

function Set-ServiceStartup {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$StartupType  # Automatic, Manual, Disabled
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        try {
            Write-Host "  [*] $Name -> $StartupType"
            Set-Service -Name $Name -StartupType $StartupType -ErrorAction SilentlyContinue
        } catch {
            Write-Host "    [!] Failed to set ${Name}: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function Set-ServiceStartupPattern {
    param(
        [Parameter(Mandatory)][string]$Pattern,  # wildcard like OneSyncSvc*
        [Parameter(Mandatory)][string]$StartupType
    )
    $svcs = Get-Service -Name $Pattern -ErrorAction SilentlyContinue
    foreach ($svc in $svcs) {
        Set-ServiceStartup -Name $svc.Name -StartupType $StartupType
    }
}

function Stop-And-DisableService {
    param(
        [Parameter(Mandatory)][string]$Name
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        try {
            if ($svc.Status -ne 'Stopped') {
                Write-Host "  [-] Stopping $Name"
                Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
            }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction SilentlyContinue
        } catch {
            Write-Host "    [!] Failed to stop/disable ${Name}: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

# ------------------ 1. Remote / Admin Services ------------------

Write-Host "[*] Remote / admin services..."

# Remote Registry
Stop-And-DisableService -Name "RemoteRegistry"

# Remote Desktop Services (TermService) - Disabled unless scenario requires
Stop-And-DisableService -Name "TermService"

# Remote Access services
Stop-And-DisableService -Name "RasAuto"      # Remote Access Auto Connection Manager
Stop-And-DisableService -Name "RasMan"       # Remote Access Connection Manager
Stop-And-DisableService -Name "RemoteAccess" # Routing and Remote Access

# Remote Assistance / RDP extras don't always map 1:1 as services; handled by GPO + firewall elsewhere.

# ------------------ 2. Web / FTP / Telnet / TFTP / SNMP ------------------

Write-Host "[*] Web / FTP / Telnet / TFTP / SNMP..."

Stop-And-DisableService -Name "WebClient"
Stop-And-DisableService -Name "IISADMIN"
Stop-And-DisableService -Name "W3SVC"     # World Wide Web Publishing
Stop-And-DisableService -Name "FTPSVC"    # FTP Publishing (IIS)
Stop-And-DisableService -Name "TlntSvr"   # Telnet
Stop-And-DisableService -Name "tftpd"     # TFTP (if present)
Stop-And-DisableService -Name "WDSServer" # WDS (PXE/TFTP-like; disable unless explicitly needed)
Stop-And-DisableService -Name "SNMP"
Stop-And-DisableService -Name "SNMPTRAP"

# ------------------ 3. Dangerous / Abused / Rarely Needed ------------------

Write-Host "[*] WinRM / telemetry / consumer junk..."

Stop-And-DisableService -Name "WinRM"        # Windows Remote Management

Stop-And-DisableService -Name "WerSvc"       # Windows Error Reporting
Stop-And-DisableService -Name "wisvc"        # Windows Insider Service

Stop-And-DisableService -Name "CscService"   # Offline Files

Stop-And-DisableService -Name "upnphost"     # UPnP Device Host
Stop-And-DisableService -Name "SSDPSRV"      # SSDP Discovery

Stop-And-DisableService -Name "bthserv"      # Bluetooth Support Service
Stop-And-DisableService -Name "AJRouter"     # AllJoyn Router Service
Stop-And-DisableService -Name "lfsvc"        # Geolocation Service
Stop-And-DisableService -Name "PhoneSvc"     # Phone Service
Stop-And-DisableService -Name "PimIndexMaintenanceSvc"  # Contact Data (if present)
Stop-And-DisableService -Name "RetailDemo"   # Retail Demo Service
Stop-And-DisableService -Name "WalletService"

# Xbox & gaming services
Stop-And-DisableService -Name "XblAuthManager"
Stop-And-DisableService -Name "XblGameSave"
Stop-And-DisableService -Name "XboxGipSvc"
Stop-And-DisableService -Name "XboxNetApiSvc"
Stop-And-DisableService -Name "GamingServices"
Stop-And-DisableService -Name "GameInputSvc"

# ------------------ 4. Third-party remote tools / payload-style services ------------------

Write-Host "[*] Third-party remote / payload-like services..."

$remoteToolPatterns = @(
    'teamviewer', 'anydesk', 'gotomypc', 'gotoassist', 'aeroadmin',
    'uvnc', 'ultravnc', 'tightvnc', 'realvnc', 'vnc ',
    'radmin'
)

Get-WmiObject Win32_Service | ForEach-Object {
    $svc = $_
    $nameLower = $svc.Name.ToLower()
    $dispLower = $svc.DisplayName.ToLower()

    $match = $false
    foreach ($p in $remoteToolPatterns) {
        if ($nameLower -like "*$p*" -or $dispLower -like "*$p*") {
            $match = $true
            break
        }
    }

    if ($match) {
        Write-Host "  [-] Disabling remote tool service: $($svc.Name) ($($svc.DisplayName))" -ForegroundColor Yellow
        try {
            if ($svc.State -ne "Stopped") {
                Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
            }
            Set-Service -Name $svc.Name -StartupType Disabled -ErrorAction SilentlyContinue
        } catch {}
    }
}

# ------------------ 5. Network Services ------------------

Write-Host "[*] Network discovery / peer services..."

# Function Discovery services -> Manual
Set-ServiceStartup -Name "FDResPub" -StartupType "Manual"   # Function Discovery Resource Publication
Set-ServiceStartup -Name "fdPHost" -StartupType "Manual"    # Function Discovery Provider Host

# Peer networking grouping/name resolution -> Disabled
Stop-And-DisableService -Name "p2psvc"      # Peer Networking Grouping
Stop-And-DisableService -Name "PNRPsvc"     # Peer Name Resolution Protocol

# HomeGroup (older Windows)
Stop-And-DisableService -Name "HomeGroupListener"
Stop-And-DisableService -Name "HomeGroupProvider"

# Workstation & Server -> Automatic (KEEP)
Set-ServiceStartup -Name "LanmanWorkstation" -StartupType "Automatic"
Set-ServiceStartup -Name "LanmanServer"      -StartupType "Automatic"

# ------------------ 6. Hyper-V / Virtualization (guests) ------------------

Write-Host "[*] Hyper-V guest services (disabled unless this is a Hyper-V host)..."

Stop-And-DisableService -Name "vmms"                # Hyper-V Virtual Machine Management (host)
Stop-And-DisableService -Name "vmicexchange"        # Data Exchange
Stop-And-DisableService -Name "vmicguestinterface"  # Guest Service Interface
Stop-And-DisableService -Name "vmictimesync"        # Time Synchronization
Stop-And-DisableService -Name "vmicvmsession"       # PowerShell Direct
Stop-And-DisableService -Name "vmicheartbeat"
Stop-And-DisableService -Name "vmicshutdown"

# ------------------ 7. Security-Critical Services (KEEP ENABLED) ------------------

Write-Host "[*] Security-critical core services..."

# Windows Defender AV
Set-ServiceStartup -Name "WinDefend" -StartupType "Automatic"

# Windows Defender Firewall
Set-ServiceStartup -Name "mpssvc" -StartupType "Automatic"

# Security Center
Set-ServiceStartup -Name "wscsvc" -StartupType "Automatic"

# Windows Update
Set-ServiceStartup -Name "wuauserv" -StartupType "Automatic"

# Background Intelligent Transfer Service
Set-ServiceStartup -Name "BITS" -StartupType "Automatic"

# Cryptographic Services
Set-ServiceStartup -Name "CryptSvc" -StartupType "Automatic"

# DHCP Client
Set-ServiceStartup -Name "Dhcp" -StartupType "Automatic"

# DNS Client
Set-ServiceStartup -Name "Dnscache" -StartupType "Automatic"

# IP Helper
Set-ServiceStartup -Name "iphlpsvc" -StartupType "Automatic"

# Task Scheduler
Set-ServiceStartup -Name "Schedule" -StartupType "Automatic"

# Time Service
Set-ServiceStartup -Name "W32Time" -StartupType "Automatic"

# Windows Installer
Set-ServiceStartup -Name "msiserver" -StartupType "Manual"

# Workstation & Server already set above

# ------------------ 8. Print / Fax ------------------

Write-Host "[*] Print / fax..."

# Print Spooler: Disabled unless scenario explicitly requires printing
Stop-And-DisableService -Name "Spooler"

# Fax
Stop-And-DisableService -Name "Fax"

# ------------------ 9. Media Services ------------------

Write-Host "[*] Media / streaming..."

Stop-And-DisableService -Name "WMPNetworkSvc"  # Windows Media Player Network Sharing

# ------------------ 10. System Restore / Backup ------------------

Write-Host "[*] System restore / backup services..."

Stop-And-DisableService -Name "swprv"      # Microsoft Software Shadow Copy Provider
Stop-And-DisableService -Name "VSS"        # Volume Shadow Copy (unless scenario needs backups)

Stop-And-DisableService -Name "SDRSVC"     # Windows Backup
Stop-And-DisableService -Name "wbengine"   # Block Level Backup Engine Service

# ------------------ 11. Identity Services ------------------

Write-Host "[*] Identity / logging..."

Stop-And-DisableService -Name "UALSVC"     # User Access Logging
Stop-And-DisableService -Name "miiserver"  # Identity Manager, if present

# Application Identity -> Manual (for AppLocker)
Set-ServiceStartup -Name "AppIDSvc" -StartupType "Manual"

# ------------------ 12. Diagnostic / Telemetry ------------------

Write-Host "[*] Diagnostics / telemetry..."

Stop-And-DisableService -Name "DiagTrack"        # Connected User Experiences & Telemetry

Set-ServiceStartup -Name "DPS"            -StartupType "Manual"  # Diagnostic Policy Service
Set-ServiceStartup -Name "WdiServiceHost" -StartupType "Manual"
Set-ServiceStartup -Name "WdiSystemHost"  -StartupType "Manual"

# ------------------ 13. Cloud, Sync, Store ------------------

Write-Host "[*] Cloud / sync / Store..."

Stop-And-DisableService -Name "InstallService"   # Microsoft Store Install Service

Set-ServiceStartup -Name "WaaSMedicSvc" -StartupType "Manual"  # Windows Update Medic Service

# OneSync / Sync Host / Push / State Repository (pattern-based services)
Set-ServiceStartupPattern -Pattern "OneSyncSvc*"        -StartupType "Disabled"
Set-ServiceStartupPattern -Pattern "WpnUserService*"    -StartupType "Disabled"
Stop-And-DisableService -Name "WpnService"              # Windows Push Notifications
Set-ServiceStartup -Name "StateRepository" -StartupType "Manual"

# ------------------ 14. Suspicious / Random-Name Services ------------------

Write-Host "[*] Hunting suspicious/random-name autorun services..." -ForegroundColor Cyan

# NEVER TOUCH THESE
$ProtectedServices = @(
    'WinDefend',
    'WdNisSvc',
    'Sense',
    'SecurityHealthService',
    'wscsvc',
    'mpssvc',
    'CryptSvc',
    'WaaSMedicSvc'
)

$badRoots = @(
    'c:\users\',
    'c:\programdata\',
    'c:\temp\',
    'c:\tmp\'
)

$quarantine = "C:\Quarantine"
if (-not (Test-Path $quarantine)) {
    New-Item -ItemType Directory -Path $quarantine | Out-Null
}

$svcWmi = Get-WmiObject Win32_Service

foreach ($svc in $svcWmi) {

    # Never touch protected services
    if ($ProtectedServices -contains $svc.Name) { continue }

    if ($svc.StartMode -ne "Auto") { continue }

    $path = ($svc.PathName -replace '"','').Trim()
    if ([string]::IsNullOrWhiteSpace($path)) { continue }

    $lowerPath = $path.ToLower()
    $suspicious = $false

    foreach ($root in $badRoots) {
        if ($lowerPath.StartsWith($root)) {
            $suspicious = $true
            break
        }
    }

    if (-not $suspicious) {
        if (-not ($lowerPath.StartsWith('c:\windows') -or
                  $lowerPath.StartsWith('c:\program files') -or
                  $lowerPath.StartsWith('c:\program files (x86)'))) {
            $suspicious = $true
        }
    }

    if (-not $suspicious) {
        if ($svc.Name -match '^(svc|service)[A-Za-z0-9_]{3,}$' -or
            $svc.Name -match '^[A-Za-z]{3,}\d{3,}$') {
            $suspicious = $true
        }
    }

    if (-not $suspicious) { continue }

    Write-Host "  [!] Suspicious service detected: $($svc.Name) ($($svc.DisplayName))" -ForegroundColor Yellow
    Write-Host "      Path: $path"

    try {
        if ($svc.State -ne "Stopped") {
            Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
        }
        Set-Service -Name $svc.Name -StartupType Disabled -ErrorAction SilentlyContinue
    } catch {}

    if ($path -match '^(.*\.exe)') {
        $exePath = $Matches[1]
        if (Test-Path $exePath) {
            try {
                Write-Host "      Quarantining $exePath"
                Move-Item -Path $exePath -Destination $quarantine -Force
            } catch {
                Write-Host "      [!] Could not quarantine ${exePath}" -ForegroundColor DarkYellow
            }
        }
    }
}

Write-Host "`n=== Service Hardening Complete ===" -ForegroundColor Green
Write-Host "Verify scenario-required services against the README and re-enable only what is explicitly needed."
