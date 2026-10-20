# ================================
# Full Audit Policy Hardening
# ================================

$valid = auditpol /list /subcategory:* |
    Where-Object { $_ -match '^\s{2}\S' } |
    ForEach-Object { $_.Trim() }

function Set-Audit {
    param ($Name)
    if ($valid -contains $Name) {
        auditpol /set /subcategory:"$Name" /success:enable /failure:enable
    } else {
        Write-Host "[SKIP] Subcategory not supported: $Name" -ForegroundColor DarkYellow
    }
}

# ---------------------------------------------------------
# Detect current user
# ---------------------------------------------------------
$currentUserFull = (whoami.exe) 2>$null
if (-not $currentUserFull) {
    $currentUser = $env:USERNAME
} else {
    $currentUser = $currentUserFull.Split("\")[-1]
}

Write-Host "[*] Applying Audit Policies..." -ForegroundColor Cyan
Write-Host "[*] Current user detected: $currentUser" -ForegroundColor Yellow
Write-Host "[*] NOTE: All user actions, including those of '$currentUser', will be audited." -ForegroundColor Yellow
Write-Host ""

# ---- ACCOUNT LOGON EVENTS ----
$accountLogon = @(
    "Credential Validation",
    "Kerberos Authentication Service",
    "Kerberos Service Ticket Operations"
)

foreach ($item in $accountLogon) {
    Set-Audit $item
}

# ---- ACCOUNT MANAGEMENT ----
$accountMgmt = @(
    "Application Group Management",
    "Computer Account Management",
    "Distribution Group Management",
    "Other Account Management Events",
    "Security Group Management",
    "User Account Management"
)

foreach ($item in $accountMgmt) {
    Set-Audit $item
}

# ---- DS ACCESS ----
$dsAccess = @(
    "Directory Service Access",
    "Directory Service Changes"
)

foreach ($item in $dsAccess) {
    Set-Audit $item
}

# ---- LOGON / LOGOFF ----
$logon = @(
    "Account Lockout",
    "Logoff",
    "Logon",
    "Other Logon/Logoff Events",
    "Special Logon",
    "Logon Using Explicit Credentials",
    "Group Membership"
)

foreach ($item in $logon) {
    Set-Audit $item
}

# ---- OBJECT ACCESS ----
$objectAccess = @(
    "Application Generated",
    "Certification Services",
    "Detailed File Share",
    "File System",
    "Filtering Platform Connection",
    "Filtering Platform Packet Drop",
    "Handle Manipulation",
    "Kernel Object",
    "Other Object Access Events",
    "Registry",
    "Removable Storage",
    "SAM"
)

foreach ($item in $objectAccess) {
    Set-Audit $item
}

# ---- POLICY CHANGE ----
$policyChange = @(
    "Audit Policy Change",
    "Authentication Policy Change",
    "Authorization Policy Change",
    "MPSSVC Rule-Level Policy Change",
    "Other Policy Change Events"
)

foreach ($item in $policyChange) {
    Set-Audit $item
}

# ---- PRIVILEGE USE ----
$privUse = @(
    "Sensitive Privilege Use",
    "Non Sensitive Privilege Use",
    "Other Privilege Use Events"
)

foreach ($item in $privUse) {
    Set-Audit $item
}

# ---- SYSTEM ----
$systemCat = @(
    "IPsec Driver",
    "Other System Events",
    "Security State Change",
    "Security System Extension",
    "System Integrity"
)

foreach ($item in $systemCat) {
    Set-Audit $item
}

# ================================
# Local Security Options (Advanced Audit)
# ================================
Write-Host "[*] Applying Local Security Option Audit Settings..." -ForegroundColor Cyan

# Audit: Audit access of global system objects → Disabled
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "AuditBaseObjects" /t REG_DWORD /d 0 /f

# Audit: Audit use of Backup/Restore privilege → Disabled
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "FullPrivilegeAuditing" /t REG_DWORD /d 0 /f

# Audit: Force audit policy subcategory settings → Enabled
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "SCENoApplyLegacyAuditPolicy" /t REG_DWORD /d 1 /f

# Audit: Shutdown system immediately if security log cannot be written → Enabled
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "CrashOnAuditFail" /t REG_DWORD /d 1 /f

Write-Host "[*] Audit Policy Hardening Applied Successfully." -ForegroundColor Green
