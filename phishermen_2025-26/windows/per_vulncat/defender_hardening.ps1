Write-Host "[*] Enabling Windows Defender services..."

$services = @(
    "WinDefend",   # Defender AV
    "wscsvc",      # Security Center
    "mpssvc"       # Firewall dependency
)

foreach ($svc in $services) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s) {
        Set-Service -Name $svc -StartupType Automatic
        if ($s.Status -ne "Running") {
            Start-Service $svc
        }
    }
}

Write-Host "[*] Configuring Defender preferences..."

Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisableScriptScanning $false

Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent 1

Set-MpPreference -PUAProtection Enabled

Set-MpPreference -ScanScheduleDay 0
Set-MpPreference -ScanScheduleTime 120

Write-Host "[*] Updating Defender signatures..."
Update-MpSignature

Write-Host "[+] Windows Defender hardened."
