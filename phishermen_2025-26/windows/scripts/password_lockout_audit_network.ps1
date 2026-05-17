# ============================================================
# 1. PASSWORD POLICY + ACCOUNT LOCKOUT POLICY (SECEDIT TEMPLATE)
# ============================================================

net accounts `
  /minpwlen:10 `
  /maxpwage:60 `
  /minpwage:1 `
  /lockoutthreshold:10 `
  /lockoutduration:30 `
  /lockoutwindow:30

# ============================================================
# 2. ADVANCED AUDIT POLICY OVERRIDE
# Force audit subcategory settings to override category settings
# ============================================================

Write-Host "[*] Enabling advanced audit policy override..."

reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    /v SCENoApplyLegacyAuditPolicy /t REG_DWORD /d 1 /f | Out-Null

# ============================================================
# 3. NETWORK LIST MANAGER - FORCE NETWORK TO PUBLIC
# ============================================================

Write-Host "[*] Forcing all untrusted networks to Public profile..."

# Network category values:
# 0 = Public
# 1 = Private
# 2 = DomainAuthenticated

# Iterate all networks (NLM GUID entries)
$nlmPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"

if (Test-Path $nlmPath) {
    Get-ChildItem $nlmPath | ForEach-Object {

        $profileKey = $_.PsPath

        # Always force Public for safety unless DomainAuthenticated
        $category = (Get-ItemProperty -Path $profileKey -Name Category -ErrorAction SilentlyContinue).Category

        if ($category -ne 2) {
            # force Public
            Set-ItemProperty -Path $profileKey -Name Category -Value 0 -Force
            Write-Host "  [-] Set network $($_.PSChildName) to Public"
        }
    }
} else {
    Write-Host "[!] NetworkList Profiles registry path not found."
}

Write-Host "`n=== Completed Policy Configurations ===" -ForegroundColor Green
