[CmdletBinding()]
param(
    [switch]$AllowRDP,
    [string[]]$AllowedRulePatterns = @()
)

Write-Host "=== Unified Firewall Hardening ===" -ForegroundColor Cyan

# Ensure NetSecurity module is present
if (-not (Get-Module -ListAvailable -Name NetSecurity)) {
    Write-Error "NetSecurity module not available - Windows 8+/Server 2012+ required."
    exit 1
}

Import-Module NetSecurity -ErrorAction SilentlyContinue

# =====================================================================
# 1. Firewall Profile Config (Merged Strongest Settings)
# =====================================================================

Write-Host "`n[*] Configuring firewall profiles..." -ForegroundColor Cyan

$profiles = @("Domain","Private","Public")
$logPath = "C:\Windows\System32\LogFiles\Firewall\pfirewall.log"

foreach ($p in $profiles) {
    Set-NetFirewallProfile -Profile $p `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow `
        -AllowInboundRules True `
        -AllowLocalFirewallRules True `
        -AllowLocalIPsecRules True `
        -NotifyOnListen False `
        -LogAllowed True `
        -LogBlocked True `
        -LogFileName $logPath `
        -LogMaxSizeKilobytes 6500 `
        -ErrorAction SilentlyContinue
}

Write-Host "[+] Profiles ON, Inbound Block, Outbound Allow, logging=6500KB" -ForegroundColor Green

# =====================================================================
# 2. Bad category lists (Merged Both Scripts)
# =====================================================================

$BadPatterns = @(
    # Remote tools
    "Remote Assistance","Remote Desktop","Remote Event Log","WMI","WS-Management",
    "TeamViewer","AnyDesk","VNC",

    # Networking
    "File and Printer Sharing","UPnP","SSDP",

    # Protocols
    "Telnet","FTP","TFTP","SMTP","SNMP","SNMP Trap",

    # SQL / IIS / Java / Python / PHP / Node servers
    "SQL Server","SQL Browser","Web Server (IIS)","IIS",
    "Java","Python","Node","PHP",

    # Hacking / backdoor tools
    "Netcat","ncat","nc ",

    # Games
    "Steam","Minecraft"
)

# Suspicious program path patterns
$SuspiciousPaths = @(
    "\AppData\","\ProgramData\","\Users\Public","\Temp\","\Downloads\","\Desktop\","$Recycle"
)

# =====================================================================
# 3. Allowed Rule Check (Scenario / Whitelist)
# =====================================================================

function Is-AllowedRule {
    param([Microsoft.Windows.Firewall.Commands.NetFirewallRule]$Rule)
    foreach ($pat in $AllowedRulePatterns) {
        if ($Rule.DisplayName -like "*$pat*" -or $Rule.Group -like "*$pat*") {
            return $true
        }
    }
    return $false
}

# =====================================================================
# 4. Suspicious Category Check (Merged)
# =====================================================================

function Is-BadCategoryRule {
    param([Microsoft.Windows.Firewall.Commands.NetFirewallRule]$Rule)

    foreach ($pat in $BadPatterns) {
        if ($Rule.DisplayName -like "*$pat*" -or $Rule.Group -like "*$pat*") {
            return $true
        }
    }

    # ICMP inbound blocked by default (unless allowed)
    if ($Rule.DisplayName -like "*ICMP*" -or $Rule.DisplayName -like "*Ping*") {
        return $true
    }

    return $false
}

# =====================================================================
# 5. Suspicious Application Rule Check (Merged/Improved)
# =====================================================================

function Is-SuspiciousApplicationRule {
    param([Microsoft.Windows.Firewall.Commands.NetFirewallRule]$Rule)

    $appFilters = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
    if (-not $appFilters) {
        if (-not (Is-AllowedRule -Rule $Rule)) { return $true }
        return $false
    }

    foreach ($af in $appFilters) {
        $prog = $af.Program

        if ([string]::IsNullOrWhiteSpace($prog)) {
            if (-not (Is-AllowedRule -Rule $Rule)) { return $true }
            continue
        }

        # Check suspicious directory paths
        foreach ($sp in $SuspiciousPaths) {
            if ($prog -like "*$sp*") { return $true }
        }

        # Unsigned or Invalid signatures
        if (Test-Path $prog) {
            try {
                $sig = Get-AuthenticodeSignature $prog
                if ($sig.Status -ne "Valid") { return $true }
            } catch { return $true }
        } else {
            return $true  # Missing file = suspicious
        }
    }

    return $false
}

# =====================================================================
# 6. Inbound Rule Processing (Full Merge)
# =====================================================================

Write-Host "`n[*] Evaluating inbound rules..." -ForegroundColor Cyan

$inboundRules = Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue

foreach ($rule in $inboundRules) {

    if ($rule.Enabled -eq "False") { continue }

    # Preserve allowed patterns (scenario-provided)
    if (Is-AllowedRule -Rule $rule) {
        Write-Host "  [+] Keeping scenario rule: $($rule.DisplayName)" -ForegroundColor Green
        continue
    }

    # Allow RDP only if flag passed
    if ($AllowRDP -and $rule.DisplayName -like "*Remote Desktop*") {
        Write-Host "  [+] Keeping RDP (AllowRDP enabled): $($rule.DisplayName)" -ForegroundColor Green
        continue
    }

    $disable = $false

    # Bad category rule
    if (Is-BadCategoryRule -Rule $rule) {
        $disable = $true
    }

    # Suspicious program rule
    if (!$disable -and (Is-SuspiciousApplicationRule -Rule $rule)) {
        $disable = $true
    }

    if ($disable) {
        Write-Host "  [-] Disabling rule: $($rule.DisplayName) (Group: $($rule.Group))" -ForegroundColor Yellow
        Set-NetFirewallRule -Name $rule.Name -Enabled False -ErrorAction SilentlyContinue
    }
}

Write-Host "`n=== Inbound Rule Hardening Complete ===" -ForegroundColor Green

# =====================================================================
# 7. Outbound Malware Blocking Helper
# =====================================================================

function New-MalwareOutboundBlockRule {
    param([Parameter(Mandatory=$true)][string]$ProgramPath)

    if (-not (Test-Path $ProgramPath)) {
        Write-Host "[!] File does not exist: $ProgramPath" -ForegroundColor Red
        return
    }

    $ruleName = "Block-Malware-" + [IO.Path]::GetFileName($ProgramPath)

    Write-Host "[*] Blocking outbound for suspicious executable: $ProgramPath"

    New-NetFirewallRule `
        -DisplayName $ruleName `
        -Direction Outbound `
        -Action Block `
        -Program $ProgramPath `
        -Profile Any `
        -Enabled True
}

Write-Host "`n=== Unified Firewall Hardening Complete ===" -ForegroundColor Green
Write-Host "Profiles enforced, logs enabled, inbound rules cleaned."
Write-Host "Allowed patterns: $($AllowedRulePatterns -join ', ')"
Write-Host "RDP Allowed: $AllowRDP"
