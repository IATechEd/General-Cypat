[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Service
)

Write-Host "=== CyberPatriot Service Hardening Framework ===" -ForegroundColor Cyan

# ------------------------------
# Normalize input
# ------------------------------
$Requested = $Service | ForEach-Object { $_.ToUpper() }

# ------------------------------
# Service Map
# ------------------------------
$ServiceMap = @{
    "SSH"    = @{ Name = "sshd";        Type = "HARDEN" }
    "RDP"    = @{ Name = "TermService"; Type = "HARDEN" }
    "IIS"    = @{ Name = "W3SVC";        Type = "HARDEN" }
    "FTP"    = @{ Name = "FTPSVC";       Type = "HARDEN" }
    "SMB"    = @{ Name = "LanmanServer"; Type = "HARDEN" }
    "DNS"    = @{ Name = "DNS";          Type = "HARDEN" }
    "DHCP"   = @{ Name = "DHCPServer";   Type = "HARDEN" }
    "SQL"    = @{ Name = "MSSQLSERVER";  Type = "HARDEN" }
    "WINRM"  = @{ Name = "WinRM";        Type = "HARDEN" }
    "PRINT"  = @{ Name = "Spooler";      Type = "HARDEN" }
}

# ------------------------------
# Services commonly abused in CP
# ------------------------------
$DangerServices = @(
    "TlntSvr",
    "RemoteRegistry",
    "SNMP",
    "SNMPTRAP",
    "Browser",
    "Fax",
    "WerSvc",
    "SharedAccess",
    "SSDPSRV",
    "upnphost"
)

# ------------------------------
# Helper Functions
# ------------------------------
function Enable-ServiceSafe {
    param ($Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host "[+] Enabling $Name"
        Set-Service -Name $Name -StartupType Automatic
        if ($svc.Status -ne "Running") {
            Start-Service $Name
        }
    }
}

function Disable-ServiceSafe {
    param ($Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host "[-] Disabling $Name"
        Stop-Service $Name -Force -ErrorAction SilentlyContinue
        Set-Service $Name -StartupType Disabled
    }
}

# ------------------------------
# HARDENERS
# ------------------------------
function Harden-SSH {
    Enable-ServiceSafe "sshd"

    $cfg = "C:\ProgramData\ssh\sshd_config"
    if (Test-Path $cfg) {
        Write-Host "[*] Hardening SSH config"
        (Get-Content $cfg) `
            -replace 'PasswordAuthentication yes','PasswordAuthentication no' `
            -replace '#?PermitRootLogin .*','PermitRootLogin no' `
            | Set-Content $cfg
    }

    New-NetFirewallRule -DisplayName "Allow SSH (Domain)" `
        -Protocol TCP -LocalPort 22 `
        -Direction Inbound -Action Allow `
        -Profile Domain -ErrorAction SilentlyContinue

    Restart-Service sshd -ErrorAction SilentlyContinue
}

function Harden-RDP {
    Enable-ServiceSafe "TermService"

    Set-ItemProperty `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" `
        -Name "fDenyTSConnections" -Value 0

    Set-ItemProperty `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
        -Name "UserAuthentication" -Value 1

    New-NetFirewallRule -DisplayName "Allow RDP (Domain)" `
        -Protocol TCP -LocalPort 3389 `
        -Direction Inbound -Action Allow `
        -Profile Domain -ErrorAction SilentlyContinue
}

function Harden-IIS {
    Enable-ServiceSafe "W3SVC"

    Disable-WindowsOptionalFeature -Online -FeatureName IIS-WebDAV -NoRestart -ErrorAction SilentlyContinue

    New-NetFirewallRule -DisplayName "Allow HTTPS" `
        -Protocol TCP -LocalPort 443 `
        -Direction Inbound -Action Allow `
        -Profile Domain -ErrorAction SilentlyContinue
}

function Harden-FTP {
    Enable-ServiceSafe "FTPSVC"

    Import-Module WebAdministration -ErrorAction SilentlyContinue

    Set-WebConfigurationProperty `
        -Filter system.ftpServer/security/authentication/anonymousAuthentication `
        -Name enabled -Value false

    Set-WebConfigurationProperty `
        -Filter system.ftpServer/security/ssl `
        -Name controlChannelPolicy -Value RequireSsl

    New-NetFirewallRule -DisplayName "Allow FTP Secure" `
        -Protocol TCP -LocalPort 21 `
        -Direction Inbound -Action Allow `
        -Profile Domain -ErrorAction SilentlyContinue
}

function Harden-SMB {
    Enable-ServiceSafe "LanmanServer"

    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
    Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
    Set-SmbServerConfiguration -EnableGuestAccess $false -Force
}

function Harden-WINRM {
    Enable-ServiceSafe "WinRM"
    winrm quickconfig -force | Out-Null
}

function Harden-PRINT {
    Enable-ServiceSafe "Spooler"
}

function Harden-DNS { Enable-ServiceSafe "DNS" }
function Harden-DHCP { Enable-ServiceSafe "DHCPServer" }
function Harden-SQL  { Enable-ServiceSafe "MSSQLSERVER" }

# ------------------------------
# APPLY HARDENING
# ------------------------------
foreach ($key in $Requested) {
    if ($ServiceMap.ContainsKey($key)) {
        Write-Host "[*] Hardening $key"
        & ("Harden-" + $key)
    }
}

# ------------------------------
# DISABLE DANGEROUS SERVICES
# ------------------------------
Write-Host "[*] Disabling non-essential risky services..."
foreach ($svc in $DangerServices) {
    Disable-ServiceSafe $svc
}

Write-Host "=== Service Hardening Complete ===" -ForegroundColor Green
