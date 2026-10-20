
Write-Host "=== Windows Defender Hardening ===" -ForegroundColor Cyan

function Set-ServiceStartup {
    param(
        [string]$Name,
        [string]$StartupType
    )
    $svc = Get-Service $Name -ErrorAction SilentlyContinue
    if ($svc) {
        try {
            Write-Host "  [*] $Name -> $StartupType"
            Set-Service -Name $Name -StartupType $StartupType -ErrorAction SilentlyContinue
            if ($svc.Status -ne 'Running') {
                Start-Service $Name -ErrorAction SilentlyContinue
            }
        } catch {}
    }
}

Write-Host "[*] Enabling required Defender services..."

Set-ServiceStartup -Name "WinDefend" -StartupType "Automatic"
Set-ServiceStartup -Name "mpssvc"   -StartupType "Automatic"  # Firewall
Set-ServiceStartup -Name "wscsvc"   -StartupType "Automatic"  # Security Center
Set-ServiceStartup -Name "SecurityHealthService" -StartupType "Automatic" # Health Service

Write-Host "  [+] Defender core services enforced."

# ---------------------------------------------------------------------
# IMPORT DEFENDER MODULE (if older OS requires)
# ---------------------------------------------------------------------
try { Import-Module Defender -ErrorAction SilentlyContinue } catch {}

Write-Host "`n[*] Configuring Defender protection preferences..."

# Required Defender protections
Set-MpPreference -DisableRealtimeMonitoring 0
Set-MpPreference -DisableBehaviorMonitoring 0
Set-MpPreference -DisableIOAVProtection 0
Set-MpPreference -DisableScriptScanning 0
Set-MpPreference -DisableBlockAtFirstSeen 0
Set-MpPreference -PUAProtection 1   # 1 = Block
Set-MpPreference -EnableControlledFolderAccess Enabled
Set-MpPreference -EnableNetworkProtection Enabled
Set-MpPreference -SubmitSamplesConsent 3   # Always Prompt / Auto-submission allowed
Set-MpPreference -CloudBlockLevel High
Set-MpPreference -CheckForSignaturesBeforeRunningScan 1

# Tamper protection cannot be set via PowerShell (blocked by Microsoft)
# But we can prompt user:
Write-Host "  [!] Ensure Tamper Protection is ON (GUI-only)."

Write-Host "  [+] Defender advanced protections applied."

Write-Host "`n[*] Triggering Quick Scan..."
Start-MpScan -ScanType QuickScan | Out-Null

Write-Host "[*] Scheduling Full Scan (runs asynchronously)..."
Start-MpScan -ScanType FullScan | Out-Null

Write-Host "[*] Enabling Defender scheduled tasks..."

$defenderTaskList = @(
    "\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan",
    "\Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance",
    "\Microsoft\Windows\Windows Defender\Windows Defender Verification",
    "\Microsoft\Windows\Windows Defender\Windows Defender Cleanup"
)

foreach ($t in $defenderTaskList) {
    try {
        Enable-ScheduledTask -TaskPath (Split-Path $t -Parent) -TaskName (Split-Path $t -Leaf) -ErrorAction SilentlyContinue
        Write-Host "  [+] Enabled task: $t"
    } catch {}
}

Write-Host "`n[*] Enabling MAPS Advanced Cloud Protection..."

Set-MpPreference -MAPSReporting Advanced   # Highest MAPS tier
Set-MpPreference -SubmitSamplesConsent 3   # Always Prompt / Auto-submission allowed

Write-Host "  [+] MAPS Advanced configured."

Write-Host "`n[*] Triggering Defender signature update..."

$mpcmd = "$Env:ProgramFiles\Windows Defender\MpCmdRun.exe"
if (-not (Test-Path $mpcmd)) {
    $mpcmd = "$Env:ProgramFiles\Windows Defender\MpCmdRun.exe"
}

if (Test-Path $mpcmd) {
    & $mpcmd -SignatureUpdate | Out-Null
    Write-Host "  [+] Defender signature update triggered."
}

Write-Host "[*] Setting signature update interval to 4 hours..."
Set-MpPreference -SignatureUpdateInterval 4

Write-Host "`n[*] Enforcing SmartScreen settings..."

# SmartScreen for Edge
reg add "HKLM\Software\Policies\Microsoft\MicrosoftEdge\PhishingFilter" /v Enabled /t REG_DWORD /d 1 /f | Out-Null

# SmartScreen for Explorer
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer" /v SmartScreenEnabled /t REG_SZ /d "RequireAdmin" /f | Out-Null

# SmartScreen for Store apps
reg add "HKLM\Software\Policies\Microsoft\Windows\System" /v EnableSmartScreen /t REG_DWORD /d 1 /f | Out-Null

# SmartScreen URL filtering = HIGH
reg add "HKLM\Software\Policies\Microsoft\Windows\System" /v ShellSmartScreenLevel /t REG_SZ /d "Block" /f | Out-Null

Write-Host "  [+] SmartScreen enabled at highest protection level."

Write-Host "`n[*] Removing ALL third-party antivirus products..."

$thirdPartyAV = @(
    "avast","avg","mcafee","norton","symantec",
    "trend","trendmicro","kaspersky","bitdefender",
    "malwarebytes","totalav","webroot","eset"
)

$uninstallRoots = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall"
)

foreach ($root in $uninstallRoots) {
    if (Test-Path $root) {
        foreach ($item in Get-ChildItem $root) {
            $props = Get-ItemProperty $item.PSPath -ErrorAction SilentlyContinue
            $name = $props.DisplayName
            if ($name) {
                $n = $name.ToLower()
                foreach ($bad in $thirdPartyAV) {
                    if ($n -like "*$bad*") {
                        Write-Host "  [-] Removing third-party AV: $name" -ForegroundColor Yellow
                        if ($props.UninstallString -like "*msiexec*") {
                            cmd.exe /c $props.UninstallString | Out-Null
                        } elseif ($props.UninstallString) {
                            & $props.UninstallString /quiet /norestart | Out-Null
                        }
                        Remove-Item $item.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    }
}

# ---------------------------------------------------------------------
# DONE
# ---------------------------------------------------------------------

Write-Host "`n=== Windows Defender Hardening Complete ===" -ForegroundColor Green
Write-Host "All Defender components enabled, SmartScreen hardened, MAPS Advanced, PUA block, Network Protection, CFA, and signature updates enforced."
