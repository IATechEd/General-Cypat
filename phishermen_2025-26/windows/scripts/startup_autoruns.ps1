[CmdletBinding()]
param(
    # Names of allowed startup programs (display names exactly as they appear)
    [string[]]$AllowedStartupApps = @(
        "Windows Defender notification icon"
    )
)

Write-Host "=== Startup / Autoruns Hardening (INTERACTIVE SAFE MODE) ===" -ForegroundColor Cyan
Write-Host "CyberPatriot-safe: NO automatic deletions will occur." -ForegroundColor Yellow

# ================================================================
# Helper Functions
# ================================================================

function Prompt-Delete {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [string]$Source = "Unknown",
        [string]$RegKey = $null,
        [string]$Name   = $null,
        [string]$User   = "System"
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return }

    $exists = Test-Path $Path
    $signed = $false
    $signer = "N/A"

    if ($exists) {
        try {
            $sig = Get-AuthenticodeSignature -FilePath $Path
            if ($sig.Status -eq "Valid") {
                $signed = $true
                $signer = $sig.SignerCertificate.Subject
            }
        } catch {}
    }

    Write-Host ""
    Write-Host "============================================" -ForegroundColor Cyan
    Write-Host "AUTORUN ITEM DETECTED" -ForegroundColor Yellow
    Write-Host "Source      : $Source"
    Write-Host "User/SID    : $User"
    Write-Host "Path        : $Path"
    Write-Host "Exists      : $exists"
    Write-Host "Signed      : $signed"
    Write-Host "Signer      : $signer"
    Write-Host "--------------------------------------------"
    Write-Host "Recommended : NO (CyberPatriot Safe Default)"
    Write-Host "============================================"

    $resp = Read-Host "Delete this item? (y/N)"

    if ($resp -notin @("y","Y")) {
        Write-Host "  [=] Skipped" -ForegroundColor Gray
        return
    }

    Write-Host "  [-] Deleting..." -ForegroundColor Red

    if ($RegKey -and $Name) {
        try {
            Remove-ItemProperty -Path $RegKey -Name $Name -Force -ErrorAction Stop
            Write-Host "      Registry entry removed"
        } catch {
            Write-Host "      Failed to remove registry entry"
        }
    }

    if ($exists) {
        try {
            Remove-Item $Path -Force -ErrorAction Stop
            Write-Host "      File deleted"
        } catch {
            Write-Host "      Failed to delete file"
        }
    }
}

# ================================================================
# 14.1 STARTUP FOLDERS (INTERACTIVE)
# ================================================================

Write-Host "`n[*] Reviewing Startup folders (interactive)..." -ForegroundColor Cyan

$startupDirs = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($userDir in Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue) {
    $path = "C:\Users\$($userDir.Name)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    if (Test-Path $path) {
        $startupDirs += $path
    }
}

foreach ($dir in $startupDirs | Select-Object -Unique) {
    if (-not (Test-Path $dir)) { continue }

    Write-Host "`n  Scanning: $dir"
    Get-ChildItem $dir -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -eq "desktop.ini") { return }

        Prompt-Delete `
            -Path $_.FullName `
            -Source "Startup Folder" `
            -User "Startup"
    }
}

# ================================================================
# 14.2 TASK MANAGER STARTUP APPS (READ-ONLY)
# ================================================================

Write-Host "`n[*] Enumerating Startup Apps (no deletion)..." -ForegroundColor Cyan

try {
    $startupItems = Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue
} catch {
    $startupItems = @()
}

foreach ($item in $startupItems) {
    $name = $item.Name

    $allowed = $false
    foreach ($a in $AllowedStartupApps) {
        if ($name -like "*$a*") {
            $allowed = $true
            break
        }
    }

    if (-not $allowed) {
        Write-Host "  [-] Startup item present (review only): $name"
    }
}

# ================================================================
# 14.3 AUTORUN REGISTRY KEYS (SAFE SET)
# ================================================================

Write-Host "`n[*] Reviewing autorun registry entries (interactive)..." -ForegroundColor Cyan

$AutorunRoots = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($root in $AutorunRoots) {
    if (-not (Test-Path $root)) { continue }

    $items = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue
    foreach ($p in $items.PSObject.Properties) {
        if ($p.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }

        $raw = [string]$p.Value
        $exe = ($raw -replace '^"|"$','').Split(' ')[0]

        if ($exe -match "securityhealth|defender|wscsvc") { continue }

        Prompt-Delete `
            -Path $exe `
            -Source "Autorun Registry" `
            -RegKey $root `
            -Name $p.Name `
            -User "HKLM/HKCU"
    }
}

# ================================================================
# 14.4 PER-USER AUTORUNS (INTERACTIVE)
# ================================================================

Write-Host "`n[*] Reviewing per-user autoruns (interactive)..." -ForegroundColor Cyan

Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | ForEach-Object {
    $sid = $_.PSChildName

    foreach ($rk in @(
        "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run",
        "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    )) {
        if (-not (Test-Path $rk)) { continue }

        $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }

            $raw = [string]$p.Value
            $exe = ($raw -replace '^"|"$','').Split(' ')[0]

            Prompt-Delete `
                -Path $exe `
                -Source "Per-User Autorun" `
                -RegKey $rk `
                -Name $p.Name `
                -User $sid
        }
    }
}

# ================================================================
# DONE
# ================================================================

Write-Host "`n=== Startup / Autoruns Review Complete ===" -ForegroundColor Green
Write-Host "No changes were made without explicit approval." -ForegroundColor Green
