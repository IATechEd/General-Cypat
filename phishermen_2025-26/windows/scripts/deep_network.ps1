Write-Host "=== Deep Network Services Hardening ===" -ForegroundColor Cyan

function Set-Reg {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [ValidateSet("DWord","String","MultiString")] [string]$Type = "DWord"
    )

    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }

    switch ($Type) {
        "DWord"      { New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord      -Force | Out-Null }
        "String"     { New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String     -Force | Out-Null }
        "MultiString"{ New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType MultiString -Force | Out-Null }
    }
}

function Stop-And-DisableService {
    param([string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        try {
            if ($svc.Status -ne 'Stopped') {
                Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
            }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction SilentlyContinue
            Write-Host "  [-] Disabled service: $Name"
        } catch {
            Write-Host "  [!] Failed to disable service ${Name}: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

Write-Host "`n[31.1] SMB Hardening..." -ForegroundColor Cyan

# Disable SMBv1
try {
    Disable-WindowsOptionalFeature -Online -FeatureName smb1protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Write-Host "  [+] SMBv1 disabled (smb1protocol feature)."
} catch {
    Write-Host "  [!] Unable to modify SMBv1 feature (maybe not present)." -ForegroundColor Yellow
}

# Best-effort ensure SMBv2/3 present/enabled
try {
    Enable-WindowsOptionalFeature -Online -FeatureName SMB2Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Write-Host "  [+] SMBv2/3 ensured enabled (if feature present)."
} catch {}

# Disable anonymous access on server
$lanmanServer = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
Set-Reg -Path $lanmanServer -Name "RestrictNullSessAccess" -Value 1
Set-Reg -Path $lanmanServer -Name "NullSessionShares"      -Value @() -Type MultiString
Set-Reg -Path $lanmanServer -Name "NullSessionPipes"       -Value @() -Type MultiString

# Disable insecure guest logons (LanmanWorkstation)
$lanmanWSParams = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
Set-Reg -Path $lanmanWSParams -Name "AllowInsecureGuestAuth" -Value 0

# Require SMB signing (client & server)
# Client (LanmanWorkstation)
Set-Reg -Path $lanmanWSParams -Name "RequireSecuritySignature" -Value 1
Set-Reg -Path $lanmanWSParams -Name "EnableSecuritySignature"  -Value 1

# Server (LanmanServer)
Set-Reg -Path $lanmanServer -Name "RequireSecuritySignature"   -Value 1
Set-Reg -Path $lanmanServer -Name "EnableSecuritySignature"    -Value 1

Write-Host "  [+] SMB signing required, anonymous access restricted."

Write-Host "`n[31.2] Disabling NetBIOS over TCP/IP..." -ForegroundColor Cyan

# Set NetbiosOptions = 2 for all NetBT interfaces (Disable NetBIOS over TCP/IP)
$netbtPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
Get-ChildItem $netbtPath -ErrorAction SilentlyContinue | ForEach-Object {
    Set-Reg -Path $_.PsPath -Name "NetbiosOptions" -Value 2
    Write-Host "  [-] NetBIOS disabled for interface key: $($_.PSChildName)"
}

Write-Host "`n[31.3] Disabling LLMNR (multicast name resolution)..." -ForegroundColor Cyan

$dnsClientPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
Set-Reg -Path $dnsClientPol -Name "EnableMulticast" -Value 0

Write-Host "  [+] LLMNR disabled via DNS Client policy."

Write-Host "`n[31.4] Disabling mDNS / WS-Discovery / SSDP / UPnP related services..." -ForegroundColor Cyan

# Services:
#   FDResPub  = Function Discovery Resource Publication (WS-Discovery)
#   SSDPSRV   = SSDP Discovery
#   upnphost  = UPnP Device Host
# (Network discovery is already disabled in previous sections, this reaffirms)
Stop-And-DisableService -Name "FDResPub"
Stop-And-DisableService -Name "SSDPSRV"
Stop-And-DisableService -Name "upnphost"

Write-Host "`n[31.5] Disabling WinRM / WS-Man..." -ForegroundColor Cyan

# Delete WinRM listeners
try {
    winrm delete winrm/config/Listener?Address=*+Transport=HTTP  2>$null | Out-Null
    winrm delete winrm/config/Listener?Address=*+Transport=HTTPS 2>$null | Out-Null
    Write-Host "  [+] WinRM listeners removed (HTTP/HTTPS)."
} catch {
    Write-Host "  [!] WinRM listener deletion may have failed or not configured." -ForegroundColor Yellow
}

# Stop and disable WinRM service
Stop-And-DisableService -Name "WinRM"

Write-Host "  [+] WinRM/WS-Man disabled (no remote shells / PSRemoting)."

Write-Host "`n[31.6] Disabling DCOM and Remote Assistance..." -ForegroundColor Cyan

# Disable DCOM
$olePath = "HKLM:\SOFTWARE\Microsoft\Ole"
Set-Reg -Path $olePath -Name "EnableDCOM" -Value "N" -Type String

Write-Host "  [+] DCOM disabled (EnableDCOM = 'N')."

# Disable Remote Assistance via policy
$raPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
Set-Reg -Path $raPath -Name "fAllowToGetHelp"    -Value 0
Set-Reg -Path $raPath -Name "fAllowUnsolicited"  -Value 0

Write-Host "  [+] Remote Assistance disabled by policy."

# (Remote Event Log inbound already blocked in firewall hardening.)


Write-Host "`n[31.7] Disabling NFS / WebDAV / IIS components..." -ForegroundColor Cyan

# Services:
#   WebClient   = WebDAV client
#   NfsClnt     = NFS Client (service name may vary)
#   NfsService  = NFS Server (on some versions)
#   W3SVC       = World Wide Web Publishing Service (IIS)
#   IISADMIN    = IIS Admin Service

Stop-And-DisableService -Name "WebClient"
Stop-And-DisableService -Name "NfsClnt"
Stop-And-DisableService -Name "NfsService"
Stop-And-DisableService -Name "W3SVC"
Stop-And-DisableService -Name "IISADMIN"

# Also try disabling optional features (best-effort, ignore failures)
$featuresToDisable = @(
    "NFS-Client",
    "NFS-Server",
    "ServicesForNFS-ClientOnly",
    "WebDAV-Redirector",
    "IIS-WebServerRole",
    "IIS-WebServer"
)

foreach ($feat in $featuresToDisable) {
    try {
        Disable-WindowsOptionalFeature -Online -FeatureName $feat -NoRestart -ErrorAction SilentlyContinue | Out-Null
        Write-Host "  [-] Optional feature disabled (if present): $feat"
    } catch {}
}

Write-Host "`n=== Deep Network Services Hardening Complete ===" -ForegroundColor Green
Write-Host "SMB hardened, NetBIOS/LLMNR/mDNS/UPnP off, WinRM & DCOM disabled, NFS/WebDAV/IIS shut down."
