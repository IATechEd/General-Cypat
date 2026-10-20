param(
    # Ports that are allowed to be LISTENING even if in the suspicious list (scenario web/db/etc.)
    [int[]]$ScenarioAllowedPorts = @(),

    # Service names that MUST NOT be disabled, even if in the “bad services” list
    [string[]]$AllowedServiceNames = @()
)

Write-Host "=== Network & Service Hardening ===" -ForegroundColor Cyan

# ----------------------------------------------------
# DEFINITIONS
# ----------------------------------------------------

# Suspicious listening ports (from checklist)
$SuspiciousPorts = @(
    21,    # FTP
    23,    # Telnet
    25,    # SMTP
    69,    # TFTP
    80,    # HTTP (unless scenario)
    443,   # HTTPS (unless scenario)
    445,   # SMB
    3389,  # RDP
    1337,  # malware
    4444,  # meterpreter
    3306,  # MySQL
    5432,  # Postgres
    5900,  # VNC
    31337, # backdoor
    6666,  # botnet/RAT
    6667   # IRC/botnet
)

# Suspicious file path roots
$SuspiciousPaths = @(
    "C:\Users\",
    "C:\Users\Public",
    "C:\ProgramData",
    "C:\Windows\Temp",
    "C:\Temp",
    "Recycle",
    "Desktop",
    "Downloads",
    "AppData"
)

# Helper: should we treat this port as suspicious?
function Is-SuspiciousPort {
    param([int]$Port)
    if ($ScenarioAllowedPorts -contains $Port) { return $false }
    if ($SuspiciousPorts -contains $Port)     { return $true }
    return $false
}

# Helper: kill + delete
function Kill-And-Delete {
    param(
        [Parameter(Mandatory)][int]$ProcessID
    )
    try {
        $p = Get-Process -Id $ProcessID -ErrorAction SilentlyContinue
        if (-not $p) { return }

        $path = $null
        try { $path = $p.Path } catch { $path = $null }

        Write-Host "  [-] Stopping PID $ProcessID ($($p.Name))..." -ForegroundColor Yellow
        Stop-Process -Id $ProcessID -Force -ErrorAction SilentlyContinue

        if ($path -and (Test-Path $path)) {
            Write-Host "  [-] Deleting executable: $path" -ForegroundColor Yellow
            Remove-Item $path -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Write-Host "  [!] Failed to kill/delete PID ${Pid}: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ----------------------------------------------------
# 27.1 + 27.2 + 27.3 - netstat + suspicious ports + PID mapping
# ----------------------------------------------------

Write-Host "`n[*] Enumerating LISTENING ports (netstat equivalent)..." -ForegroundColor Cyan

try {
    $conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
} catch {
    Write-Host "  [!] Get-NetTCPConnection not available; falling back to netstat parsing." -ForegroundColor Yellow
    $raw = netstat -ano | Select-String "LISTENING"
    $conns = @()

    foreach ($line in $raw) {
        if ($line -match "^\s*(TCP)\s+(\S+):(\d+)\s+(\S+):(\d+|\*)\s+LISTENING\s+(\d+)$") {
            $conns += [pscustomobject]@{
                Protocol      = $matches[1]
                LocalAddress  = $matches[2]
                LocalPort     = [int]$matches[3]
                RemoteAddress = $matches[4]
                RemotePort    = $matches[5]
                State         = "Listen"
                OwningProcess = [int]$matches[6]
            }
        }
    }
}

# Build suspicious listeners table
$suspiciousListeners = @()

foreach ($c in $conns) {
    $port = $c.LocalPort
    if (Is-SuspiciousPort -Port $port) {
        $proc = $null
        try { $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue } catch {}
        $path = $null
        if ($proc) {
            try { $path = $proc.Path } catch {}
        }

        $suspiciousListeners += [pscustomobject]@{
            LocalAddress  = $c.LocalAddress
            LocalPort     = $port
            PID           = $c.OwningProcess
            ProcessName   = $proc.Name
            ProcessPath   = $path
        }
    }
}

if ($suspiciousListeners.Count -gt 0) {
    Write-Host "`n[!] Suspicious LISTENING ports detected:" -ForegroundColor Red
    $suspiciousListeners | Sort-Object LocalPort | Format-Table -AutoSize
} else {
    Write-Host "[+] No suspicious listening ports found (based on current rules)."
}

# ----------------------------------------------------
# 27.4 - Kill malicious server processes
# ----------------------------------------------------

foreach ($entry in $suspiciousListeners) {

    $procID  = $entry.PID
    $name = $entry.ProcessName
    $path = $entry.ProcessPath
    $port = $entry.LocalPort

    # Check path suspicion
    $pathSusp = $false
    foreach ($sp in $SuspiciousPaths) {
        if ($path -and $path -like "*$sp*") { $pathSusp = $true }
    }

    Write-Host "`n[!] Suspicious process listening on port ${port}:"
    Write-Host "    PID:   $procID"
    Write-Host "    Name:  $name"
    Write-Host "    Path:  $path"

    # Very rough heuristic: if we don't recognize or it's in bad path → suggest kill
    $prompt = "Kill & delete this process executable? (Y/N)"
    if ($pathSusp) {
        Write-Host "    Reason: Path is suspicious (AppData/Temp/Public/etc.)" -ForegroundColor Yellow
    }

    $yn = Read-Host $prompt
    if ($yn -match "^[Yy]") {
        Kill-And-Delete -ProcessID $procID
    }
}

# ----------------------------------------------------
# 27.5 - Review & Enforce Firewall Rules
# ----------------------------------------------------

Write-Host "`n[*] Enforcing firewall profile defaults..." -ForegroundColor Cyan

# Domain/Private/Public: Enabled, Inbound Block, Outbound Allow
Set-NetFirewallProfile -Profile Domain,Private,Public `
    -Enabled True `
    -DefaultInboundAction Block `
    -DefaultOutboundAction Allow `
    -ErrorAction SilentlyContinue

Write-Host "  [+] Domain/Private/Public: ON, Inbound=Block, Outbound=Allow."

Write-Host "[*] Disabling remote-related firewall rules..." -ForegroundColor Cyan

# Disable remote rules by group/name patterns
$fwPatterns = @(
    "Remote Desktop",
    "Remote Assistance",
    "File and Printer Sharing",
    "UPnP",
    "SNMP",
    "Telnet",
    "Remote Event Log"
)

foreach ($pat in $fwPatterns) {
    Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object {
            $_.DisplayName -like "*$pat*" -or
            $_.Group       -like "*$pat*"
        } |
        Set-NetFirewallRule -Enabled False -ErrorAction SilentlyContinue
    Write-Host "  [-] Disabled rules matching: $pat"
}

# ----------------------------------------------------
# 27.6 - Disable non-essential services
# ----------------------------------------------------

Write-Host "`n[*] Disabling non-essential services..." -ForegroundColor Cyan

# Exact/likely service names
$badServiceNames = @(
    "TlntSvr",       # Telnet
    "tftpd",         # Common TFTP daemon name
    "tftpsvc",       # Another TFTP
    "sshd",          # OpenSSH (only if not scenario-required)
    "MSFTPSVC",      # IIS FTP
    "W3SVC",         # IIS Web
    "MsDepSvc",      # Web Deploy
    "MSSQLSERVER",   # SQL Server
    "SQLBrowser",    # SQL Browser
    "RemoteRegistry",
    "TermService",   # Remote Desktop Services
    "WebClient",
    "SSDPSRV",       # SSDP Discovery
    "upnphost",      # UPnP Device Host
    "SNMP",
    "SNMPTRAP",
    "RemoteAccess",  # Routing and Remote Access
    "Iprip",         # RIP Listener
    "mnmsrvc",       # NetMeeting Remote Desktop Sharing
    "HomeGroupListener",
    "HomeGroupProvider",
    "Messenger"
)

# Fuzzy patterns for remote tools
$badServicePatterns = @(
    "teamviewer",
    "anydesk",
    "vnc",
    "ultravnc",
    "realvnc",
    "tightvnc"
)

foreach ($svc in Get-Service) {
    $name = $svc.Name
    $display = $svc.DisplayName

    # Whitelist allowed services explicitly
    if ($AllowedServiceNames -contains $name) { continue }

    $isBad = $false

    if ($badServiceNames -contains $name) { $isBad = $true }

    foreach ($pat in $badServicePatterns) {
        if ($display -like "*$pat*" -or $name -like "*$pat*") {
            $isBad = $true
        }
    }

    if ($isBad) {
        Write-Host "  [-] Disabling service: $name ($display)" -ForegroundColor Yellow
        try {
            if ($svc.Status -ne 'Stopped') {
                Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            }
            Set-Service -Name $name -StartupType Disabled -ErrorAction SilentlyContinue
        } catch {
            Write-Host "    [!] Failed to stop/disable ${name}: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}

Write-Host "`n=== Network & Service Hardening Complete ===" -ForegroundColor Green
Write-Host "Suspicious ports checked, firewall profiles enforced, remote rules disabled, bad services stopped/disabled."
