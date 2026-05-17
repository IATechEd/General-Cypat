
Write-Host "=== Network & Sharing Center Hardening ===" -ForegroundColor Cyan

# ----------------- Helpers -----------------

function Set-ServiceStartup {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$StartupType  # Automatic, Manual, Disabled
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    try {
        Write-Host "  [*] $Name -> $StartupType"
        Set-Service -Name $Name -StartupType $StartupType -ErrorAction SilentlyContinue
    } catch {
        Write-Host "    [!] Failed to set ${Name}: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Stop-And-DisableService {
    param([string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return }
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

# =========================================================
# 16.1 - SET ALL NETWORKS TO PUBLIC (UNLESS DOMAIN)
# =========================================================

Write-Host "[*] Setting all non-domain networks to Public..."

try {
    $profiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
    foreach ($p in $profiles) {
        if ($p.NetworkCategory -ne 'DomainAuthenticated') {
            Write-Host "  [-] $($p.Name): $($p.NetworkCategory) -> Public"
            Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Public -ErrorAction SilentlyContinue
        }
    }
} catch {
    Write-Host "  [!] Get-NetConnectionProfile not available on this OS, skipping." -ForegroundColor Yellow
}

# =========================================================
# 16.2 - TURN OFF NETWORK DISCOVERY
# =========================================================

Write-Host "`n[*] Turning OFF Network Discovery..."

# Disable Network Discovery firewall rules
Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Group -like "*Network Discovery*" } |
    Set-NetFirewallRule -Enabled False

# Ensure discovery-related services are disabled
Stop-And-DisableService -Name "fdPHost"   # Function Discovery Provider Host
Stop-And-DisableService -Name "FDResPub"  # Function Discovery Resource Publication
Stop-And-DisableService -Name "SSDPSRV"   # SSDP Discovery
Stop-And-DisableService -Name "upnphost"  # UPnP Device Host

# =========================================================
# 16.3 - TURN OFF FILE & PRINTER SHARING
# =========================================================

Write-Host "`n[*] Turning OFF File and Printer Sharing (all profiles)..."

# Disable all "File and Printer Sharing" firewall rules
Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Group -like "*File and Printer Sharing*" } |
    Set-NetFirewallRule -Enabled False

# Optionally remove Public folder shares (Users/Public)
# Only do this if not explicitly needed by scenario.
Write-Host "  [-] Removing default public shares (if any)..."
$shares = net share | Select-String "Users|Public"
foreach ($line in $shares) {
    if ($line -match '^(Users|Public)\s+') {
        $name = $Matches[1]
        Write-Host "    Removing share: $name"
        net share "$name" /delete /y | Out-Null
    }
}

# Disable Sharing Wizard for current user (simple UX hardening)
Write-Host "[*] Disabling Sharing Wizard (current user)..."
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" `
    /v SharingWizardOn /t REG_DWORD /d 0 /f | Out-Null

# =========================================================
# 16.4 - PASSWORD-PROTECTED SHARING = OFF (second-version-wins)
# =========================================================

Write-Host "`n[*] Setting Password-protected sharing = OFF (ForceGuest enabled)..."

# ForceGuest = 1 → "Password protected sharing" OFF (i.e., guests allowed)
# This overrides previous Classic/ForceGuest=0 settings per second-version-wins rule.
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v ForceGuest /t REG_DWORD /d 1 /f | Out-Null

Write-Host "  [!] NOTE: If CDC README explicitly requires password-protected sharing ON, set ForceGuest back to 0." -ForegroundColor Yellow

# =========================================================
# 16.5 - MEDIA STREAMING OFF
# =========================================================

Write-Host "`n[*] Turning OFF Media Streaming..."

# Disable Windows Media Player Network Sharing Service (already done in services hardening, but re-assert)
Stop-And-DisableService -Name "WMPNetworkSvc"

# Disable related firewall rules
Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Group -like "*Media Streaming*" -or $_.DisplayName -like "*WMPNetwork*" } |
    Set-NetFirewallRule -Enabled False

# =========================================================
# 16.6 - HOMEGROUP (Win10 only) - DISABLE SERVICES
# =========================================================

Write-Host "`n[*] Disabling HomeGroup services (if present)..."

Stop-And-DisableService -Name "HomeGroupListener"
Stop-And-DisableService -Name "HomeGroupProvider"

# =========================================================
# 16.7 - SMB / CIFS HARDENING
# =========================================================

Write-Host "`n[*] Applying SMB hardening (SMBv1 OFF, SMBv2/3 ON)..."

# Disable SMB1 using Windows optional features (client OS)
try {
    Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Write-Host "  [-] SMB1Protocol optional feature disabled."
} catch {
    Write-Host "  [!] Disable-WindowsOptionalFeature failed or not available." -ForegroundColor Yellow
}

# Also enforce via SmbServer configuration (server OS)
try {
    Import-Module SmbShare -ErrorAction SilentlyContinue
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -EnableSMB2Protocol $true -Force -ErrorAction SilentlyContinue
    Write-Host "  [-] Set-SmbServerConfiguration: SMB1 disabled, SMB2/3 enabled."
} catch {
    Write-Host "  [!] Set-SmbServerConfiguration not available (likely non-server edition)." -ForegroundColor Yellow
}

# Anonymous access already heavily restricted in your Security Options script (LM/NTLM hardening).

# =========================================================
# 16.8 - IPV6: KEEP ENABLED
# =========================================================

Write-Host "`n[*] Ensuring IPv6 remains ENABLED (do not disable)..."

# DisabledComponents under Tcpip6\Parameters controls IPv6 stack behavior.
# 0 = all IPv6 components enabled
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" `
    /v DisabledComponents /t REG_DWORD /d 0 /f | Out-Null

Write-Host "  [+] IPv6 kept enabled (DisabledComponents = 0)."

# =========================================================
# DONE
# =========================================================

Write-Host "`n=== Network & Sharing Center Hardening Complete ===" -ForegroundColor Green
Write-Host "All non-domain networks set to Public; Network Discovery + File/Printer sharing OFF; SMB1 disabled; IPv6 enabled."
Write-Host "If CDC README requires different sharing or password-protected sharing ON, override those specific pieces there."
