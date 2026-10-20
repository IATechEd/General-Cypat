<#
Examples:
  .\Hardening-Browsers.ps1 -AllowedBrowsers @("Edge")
  .\Hardening-Browsers.ps1 -AllowedBrowsers @("Chrome","Firefox")

Allowed browsers:
- "Edge"
- "Chrome"
- "Firefox"
#>

param(
    [string[]]$AllowedBrowsers = @()
)

Write-Host "=== Browser Hardening ===" -ForegroundColor Cyan

# Helper to safely set registry keys
function Set-Reg {
    param([string]$Path,[string]$Name,$Value,[string]$Type="DWord")
    New-Item -Path $Path -Force | Out-Null
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

if ($AllowedBrowsers -contains "Edge") {

    Write-Host "`n--- Hardening Microsoft Edge ---" -ForegroundColor Cyan

    $edgePol = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"

    Set-Reg $edgePol "SmartScreenEnabled" 1
    Set-Reg $edgePol "SmartScreenPuaEnabled" 1
    Set-Reg $edgePol "DownloadRestrictions" 1   # block dangerous file types

    # 2 = Block
    $perm = "HKLM:\SOFTWARE\Policies\Microsoft\Edge\Permissions"
    $edgeBlocks = @(
        "Camera","Microphone","Location","MotionSensors","Notifications",
        "BackgroundSync","Clipboard","SerialPorts","HIDDevices","LocalNetwork"
    )
    foreach ($p in $edgeBlocks) { Set-Reg $perm $p 2 }

    Set-Reg $edgePol "PasswordManagerEnabled" 0
    Set-Reg $edgePol "AutofillAddressEnabled" 0
    Set-Reg $edgePol "AutofillCreditCardEnabled" 0

    Set-Reg $edgePol "ExtensionsEnabled" 1
    Set-Reg $edgePol "ExtensionInstallAllowlist" "*" -Type String
    Set-Reg $edgePol "ExtensionsInstallBlocklist" "*" -Type String # Clear all non-whitelisted
    Set-Reg $edgePol "ExtensionInstallSources" "https://microsoftedge.microsoft.com/addons" -Type String

    # Remove all non-essential Edge extensions
    $edgeExtDirs = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions" -Directory -ErrorAction SilentlyContinue
    foreach ($ext in $edgeExtDirs) {
        $manifest = Join-Path $ext.FullName "manifest.json"
        if (-not (Test-Path $manifest)) { Remove-Item $ext.FullName -Recurse -Force; continue }

        $json = Get-Content $manifest -Raw | ConvertFrom-Json
        $name = ($json.name).ToLower()

        # Allowed =
        # uBlock Origin, HTTPS Everywhere, scenario-required later
        $allowed = @("ublock","https everywhere")

        $safe = $false
        foreach ($a in $allowed) { if ($name -like "*$a*") { $safe = $true } }

        if (-not $safe) {
            Remove-Item $ext.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Set-Reg $edgePol "TrackingPrevention" 2

    Write-Host "[+] Edge hardened."
}

if ($AllowedBrowsers -contains "Chrome") {

    Write-Host "`n--- Hardening Google Chrome ---" -ForegroundColor Cyan

    $chromePol = "HKLM:\SOFTWARE\Policies\Google\Chrome"

    Set-Reg $chromePol "SafeBrowsingProtectionLevel" 2    # Enhanced

    Set-Reg $chromePol "PasswordManagerEnabled" 0

    # Remove all except:
    # uBlock Origin, HTTPS Everywhere, scenario-required
    $allowedExt = @("ublock","https everywhere")

    $chromeExtDirs = Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions" -Directory -ErrorAction SilentlyContinue

    foreach ($ext in $chromeExtDirs) {
        $manifest = Join-Path $ext.FullName "manifest.json"
        if (-not (Test-Path $manifest)) { Remove-Item $ext.FullName -Recurse -Force; continue }

        $json = Get-Content $manifest -Raw | ConvertFrom-Json
        $name = ($json.name).ToLower()

        $safe = $false
        foreach ($a in $allowedExt) { if ($name -like "*$a*") { $safe = $true } }

        if (-not $safe) {
            Remove-Item $ext.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Set-Reg $chromePol "BlockThirdPartyCookies" 1
    Set-Reg $chromePol "EnableDoNotTrack" 1
    Set-Reg $chromePol "BackgroundModeEnabled" 0
    Set-Reg $chromePol "SyncDisabled" 1

    Write-Host "[+] Chrome hardened."
}

if ($AllowedBrowsers -contains "Firefox") {

    Write-Host "`n--- Hardening Firefox ---" -ForegroundColor Cyan

    # Firefox uses policies.json stored in:
    # C:\Program Files\Mozilla Firefox\distribution\policies.json
    $ffDir = "C:\Program Files\Mozilla Firefox\distribution"
    New-Item -Path $ffDir -ItemType Directory -Force | Out-Null

    $policy = @{
        policies = @{
            EnhancedTrackingProtection = "strict"

            PasswordManagerEnabled = $false
            AutofillAddressEnabled = $false
            AutofillCreditCardEnabled = $false

            DisableTelemetry = $true
            DisableFirefoxStudies = $true
            DisableHealthReports = $true

            # Disable Recommendations
            DisableProfileRefresh = $true
            EnableSearchSuggestions = $false

            Extensions = @{
                Uninstall = @("*")  # remove all first
                Install = @()       # no automatic installs
                Allowed = @(
                    "uBlock",
                    "HTTPS Everywhere"
                )
            }
        }
    }

    $json = ($policy | ConvertTo-Json -Depth 10)
    Set-Content -Path "$ffDir\policies.json" -Value $json -Encoding ASCII

    # Physically remove untrusted Firefox extensions
    $ffExt = Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -ErrorAction SilentlyContinue
    foreach ($prof in $ffExt) {
        $extDir = Join-Path $prof.FullName "extensions"
        if (Test-Path $extDir) {
            Get-ChildItem $extDir -Recurse -Force -ErrorAction SilentlyContinue |
                Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host "[+] Firefox hardened."
}

# ------------------------------------------------------------
# Done
# ------------------------------------------------------------

Write-Host "`n=== Browser Hardening Complete ===" -ForegroundColor Green
Write-Host "Browsers modified: $($AllowedBrowsers -join ', ')"
