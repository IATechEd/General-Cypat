

[CmdletBinding()]
param(
    [string[]]$AllowedApps = @()   # Add scenario-required apps here
)

Write-Host "=== Programs & Features Hardening ===" -ForegroundColor Cyan

# ============================================================
# 1. DEFINITIONS
# ============================================================

# *** HIGH-RISK / MUST-REMOVE CATEGORIES ***
$remoteAccessPatterns = @(
    "teamviewer","anydesk","gotomypc","gotoassist","logmein","vnc","uvnc","tightvnc",
    "realvnc","splashtop","supremo","aeroadmin","ammyy","remote","quickassist"
)

$hackToolsPatterns = @(
    "nmap","wireshark","hashcat","aircrack","ettercap","metasploit","mimikatz",
    "radmin","passview","ophcrack","netcat","nc","scapy","hydra"
)

$torrentPatterns = @(
    "utorrent","bittorrent","qbittorrent","torrent"
)

$adwarePatterns = @(
    "toolbar","ask","yahoo","searchprotect","optimizer","driverupdate",
    "pc optimizer","registry cleaner","pc health","assistant","wrapper","helper","updater",
    "pc doctor","web companion"
)

$oldJavaPatterns = @("java 6","java 7","java 8 update 0","jdk 1.6","jdk 1.7")
$deprecatedPatterns = @("flash","silverlight")

$gamingPatterns = @("steam","epic","origin","riot","valorant","ea app")

# *** SAFE / KEEP CATEGORIES ***
$keepPatterns = @(
    "microsoft","redistributable","visual c++","dotnet","net framework",
    "driver","graphics","intel","amd","nvidia","defender","security","vpn","displaylink"
)

# ============================================================
# 2. ENUMERATE INSTALLED APPS
# ============================================================

Write-Host "[*] Enumerating installed applications..." -ForegroundColor Cyan

$installedApps = @()
$uninstallRoots = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall"
)

foreach ($root in $uninstallRoots) {
    if (Test-Path $root) {
        $installedApps += Get-ChildItem $root | ForEach-Object {
            $props = Get-ItemProperty $_.PSPath
            [PSCustomObject]@{
                Name = $props.DisplayName
                Publisher = $props.Publisher
                UninstallString = $props.UninstallString
                Path = $_.PSPath
            }
        }
    }
}

# Remove null entries
$installedApps = $installedApps | Where-Object { $_.Name -and $_.Name.Trim() -ne "" }

# ============================================================
# 3. DETERMINE APPS TO REMOVE
# ============================================================

function Should-RemoveApp {
    param([string]$Name, [string]$Publisher)

    $n = $Name.ToLower()
    $p = ($Publisher + "").ToLower()

    # Allowed list
    foreach ($allow in $AllowedApps) {
        if ($n -like "*$allow*") { return $false }
    }

    # Keep base OS/software frameworks
    foreach ($keep in $keepPatterns) {
        if ($n -like "*$keep*" -or $p -like "*$keep*") { return $false }
    }

    # Matching malicious classes → REMOVE
    foreach ($x in $remoteAccessPatterns) { if ($n -like "*$x*") { return $true } }
    foreach ($x in $hackToolsPatterns)    { if ($n -like "*$x*") { return $true } }
    foreach ($x in $torrentPatterns)      { if ($n -like "*$x*") { return $true } }
    foreach ($x in $adwarePatterns)       { if ($n -like "*$x*") { return $true } }
    foreach ($x in $oldJavaPatterns)      { if ($n -like "*$x*") { return $true } }
    foreach ($x in $deprecatedPatterns)   { if ($n -like "*$x*") { return $true } }
    foreach ($x in $gamingPatterns)       { if ($n -like "*$x*") { return $true } }

    # Unknown publisher AND not Microsoft = REMOVE
    if ($Publisher -eq $null -or $Publisher -eq "") { return $true }
    if ($Publisher -notlike "*microsoft*") {
        # Non-Microsoft + unknown + consumer = REMOVE
        if ($n -notlike "*driver*" -and $n -notlike "*redistributable*") {
            return $true
        }
    }

    return $false
}

# ============================================================
# 4. UNINSTALL UNAPPROVED SOFTWARE
# ============================================================

Write-Host "`n[*] Evaluating installed programs for removal..." -ForegroundColor Cyan

foreach ($app in $installedApps) {

    $name = $app.Name
    $publisher = $app.Publisher
    $uninstall = $app.UninstallString

    if (Should-RemoveApp -Name $name -Publisher $publisher) {

        Write-Host "  [-] Removing unapproved software: $name" -ForegroundColor Yellow
        Write-Host "      Publisher: $publisher"

        if ($uninstall -match "msiexec") {
            # MSI uninstall
            try {
                Write-Host "      (MSI) Executing: $uninstall"
                cmd.exe /c $uninstall | Out-Null
            } catch {}
        }
        elseif ($uninstall -match "\.exe") {
            try {
                Write-Host "      Running EXE uninstaller..."
                & $uninstall /quiet /norestart | Out-Null
            } catch {}
        }
        else {
            Write-Host "      No uninstall string found - removing registry entry only."
        }

        # Remove uninstall key to prevent ghosts
        try {
            Remove-Item -Path $app.Path -Recurse -Force -ErrorAction SilentlyContinue
        } catch {}
    }
    else {
        Write-Host "  [+] Keeping: $name"
    }
}

# ============================================================
# 5. REMOVE BAD BROWSER EXTENSIONS (CHROME & EDGE)
# ============================================================

Write-Host "`n[*] Scanning Chrome/Edge extensions..." -ForegroundColor Cyan

$browserDirs = @(
    "C:\Users\*\AppData\Local\Google\Chrome\User Data\Default\Extensions",
    "C:\Users\*\AppData\Local\Microsoft\Edge\User Data\Default\Extensions"
)

foreach ($dir in $browserDirs) {
    foreach ($ext in (Get-ChildItem -Path $dir -Directory -ErrorAction SilentlyContinue)) {

        $manifest = Join-Path $ext.FullName "manifest.json"
        if (Test-Path $manifest) {
            $json = Get-Content $manifest -Raw | ConvertFrom-Json

            $name = $json.name
            $desc = $json.description
            $perm = $json.permissions

            $danger = $false

            # Suspicious publishers / low user count
            if ($name -match "video|download|duckplayer|grab|converter|recorder") { $danger = $true }
            if ($perm -contains "downloads" -or $perm -contains "fileSystem") { $danger = $true }

            # Unknown or small publisher
            if ($json.author -eq $null -or $json.author -eq "") { $danger = $true }

            if ($danger) {
                Write-Host "  [-] Removing dangerous browser extension: $name" -ForegroundColor Yellow
                Remove-Item $ext.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

# ============================================================
# 6. DISABLE WINDOWS OPTIONAL FEATURES
# ============================================================

Write-Host "`n[*] Disabling unsafe Windows Optional Features..." -ForegroundColor Cyan

$optionalDisable = @(
    "SMB1Protocol",
    "WorkFolders-Client",
    "Internet-Explorer-Optional-amd64",
    "WindowsMediaPlayer",
    "FaxServicesClientPackage",
    "XPS-Viewer"
)

foreach ($feat in $optionalDisable) {
    try {
        Write-Host "  [-] Disabling feature: $feat"
        Disable-WindowsOptionalFeature -Online -FeatureName $feat -NoRestart -ErrorAction SilentlyContinue | Out-Null
    } catch {
        Write-Host "    [!] Failed: $feat"
    }
}

# ============================================================
# DONE
# ============================================================

Write-Host "`n=== Programs & Features Hardening Complete ===" -ForegroundColor Green
Write-Host "Removed malware, hacktools, remote-control apps, torrenting tools, adware, old components, and unsafe optional features."
Write-Host "Preserved Microsoft frameworks, drivers, security tools, and scenario-required apps."
