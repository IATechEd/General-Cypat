[CmdletBinding()]
param(
    [switch]$AllowRDP,
    [string[]]$AllowedRDPUsers
)

Write-Host "=== Final Remote Desktop Hardening ===" -ForegroundColor Cyan

# ---------------------------------------------------------
# Detect current user safely
# ---------------------------------------------------------
$currentUserFull = (whoami.exe) 2>$null
$currentUser = if ($currentUserFull) {
    $currentUserFull.Split("\")[-1]
} else {
    $env:USERNAME
}

Write-Host "[*] Current user detected: $currentUser" -ForegroundColor Yellow

# ---------------------------------------------------------
# Determine current RDP access
# ---------------------------------------------------------
$currentUserHasRDP = $false
$currentUserIsAdmin = $false

try {
    Get-LocalGroupMember "Remote Desktop Users" -ErrorAction SilentlyContinue |
        ForEach-Object {
            if ($_.Name.Split("\")[-1] -eq $currentUser) {
                $currentUserHasRDP = $true
            }
        }
} catch {}

try {
    Get-LocalGroupMember "Administrators" -ErrorAction SilentlyContinue |
        ForEach-Object {
            if ($_.Name.Split("\")[-1] -eq $currentUser) {
                $currentUserIsAdmin = $true
            }
        }
} catch {}

# Preserve current user if RDP is allowed
if ($AllowRDP -and ($currentUserHasRDP -or $currentUserIsAdmin)) {
    if ($AllowedRDPUsers -notcontains $currentUser) {
        Write-Host "[*] Preserving current user's RDP access"
        $AllowedRDPUsers = @($AllowedRDPUsers) + $currentUser
    }
}

# ---------------------------------------------------------
# 1. Disable Remote Assistance
# ---------------------------------------------------------
Write-Host "[*] Disabling Remote Assistance"

reg add "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" `
    /v fAllowToGetHelp /t REG_DWORD /d 0 /f | Out-Null

Get-NetFirewallRule -DisplayName "*Remote Assistance*" -ErrorAction SilentlyContinue |
    Set-NetFirewallRule -Enabled False

# ---------------------------------------------------------
# 2. RDP Core Configuration
# ---------------------------------------------------------
if ($AllowRDP) {

    Write-Host "[*] Enabling RDP securely" -ForegroundColor Yellow

    # Allow RDP
    reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" `
        /v fDenyTSConnections /t REG_DWORD /d 0 /f | Out-Null

    # Require NLA
    reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
        /v UserAuthentication /t REG_DWORD /d 1 /f | Out-Null

    # Firewall
    Get-NetFirewallRule "Remote Desktop - User Mode (TCP-In)" -ErrorAction SilentlyContinue |
        Set-NetFirewallRule -Enabled True

    Get-NetFirewallRule "Remote Desktop - User Mode (UDP-In)" -ErrorAction SilentlyContinue |
        Set-NetFirewallRule -Enabled False

    # Service
    Set-Service TermService -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service TermService -ErrorAction SilentlyContinue

} else {

    Write-Host "[*] Disabling RDP completely"

    reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" `
        /v fDenyTSConnections /t REG_DWORD /d 1 /f | Out-Null

    Get-NetFirewallRule "*Remote Desktop*" -ErrorAction SilentlyContinue |
        Set-NetFirewallRule -Enabled False

    Stop-Service TermService -Force -ErrorAction SilentlyContinue
    Set-Service TermService -StartupType Disabled -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------
# 3. Enforce Remote Desktop Users group
# ---------------------------------------------------------
$group = "Remote Desktop Users"
$currentMembers = Get-LocalGroupMember $group -ErrorAction SilentlyContinue

if ($AllowRDP -and $AllowedRDPUsers.Count -gt 0) {

    Write-Host "[*] Enforcing RDP allowlist"

    foreach ($m in $currentMembers) {
        $name = $m.Name.Split("\")[-1]

        if ($AllowedRDPUsers -notcontains $name) {
            Write-Host "  [-] Removing $name from RDP"
            Remove-LocalGroupMember $group $m -ErrorAction SilentlyContinue
        }
    }

    foreach ($u in $AllowedRDPUsers) {
        if (Get-LocalUser $u -ErrorAction SilentlyContinue) {
            Add-LocalGroupMember $group $u -ErrorAction SilentlyContinue
            Write-Host "  [+] Allowed RDP user: $u"
        }
    }

} else {

    Write-Host "[*] Clearing RDP users group"

    foreach ($m in $currentMembers) {
        $name = $m.Name.Split("\")[-1]

        if ($name -eq $currentUser -and $currentUserHasRDP) {
            Write-Host "  [!] Preserving current user access: $name" -ForegroundColor Yellow
            continue
        }

        Remove-LocalGroupMember $group $m -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------
# 4. RDP Shadowing and Policy (conditional)
# ---------------------------------------------------------
Write-Host "[*] Configuring RDP session policies"

if ($AllowRDP) {

    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
        /v Shadow /t REG_DWORD /d 0 /f | Out-Null

    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
        /v UserAuthentication /t REG_DWORD /d 1 /f | Out-Null

    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
        /v fDenyTSConnections /f 2>$null

} else {

    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
        /v fDenyTSConnections /t REG_DWORD /d 1 /f | Out-Null
}

# ---------------------------------------------------------
# 5. Credential Delegation Hardening
# ---------------------------------------------------------
Write-Host "[*] Disabling credential delegation"

$credBase = "HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation"

reg add $credBase /v Enabled /t REG_DWORD /d 0 /f | Out-Null

Get-ChildItem $credBase -ErrorAction SilentlyContinue |
    ForEach-Object {
        reg add $_.PSPath /v Enabled /t REG_DWORD /d 0 /f | Out-Null
    }

# ---------------------------------------------------------
# Final Notice
# ---------------------------------------------------------
Write-Host "[!] Verify all Administrator and RDP-capable accounts use strong passwords" -ForegroundColor Yellow

Write-Host "`n=== Remote Desktop Hardening Complete ===" -ForegroundColor Green

if ($AllowRDP) {
    Write-Host "RDP ENABLED (secure configuration)"
    Write-Host " - NLA required"
    Write-Host " - TCP 3389 only"
    Write-Host " - Explicit allowlist enforced"
} else {
    Write-Host "RDP DISABLED"
    Write-Host " - Service stopped and disabled"
    Write-Host " - Firewall blocked"
    Write-Host " - User access removed"
}
