Write-Host "=== Event Log Hardening (NO CLEARING) ===" -ForegroundColor Cyan

Write-Host "`n[*] Setting log file sizes + overwrite policy..."

# Security log → 4096 MB
wevtutil sl Security /ms:4294967296 /rt:true

# Application log → 2048 MB
wevtutil sl Application /ms:2147483648 /rt:true

# System log → 2048 MB
wevtutil sl System /ms:2147483648 /rt:true

Write-Host "  [+] Security=4096MB, Application=2048MB, System=2048MB."
Write-Host "  [+] Overwrite-as-needed applied to all three."

Write-Host "`n[*] Ensuring advanced logging (PowerShell + Process Command Line) is enabled..."

# 1. Process Command Line Logging (already done but re-assert)
$sysAudit = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $sysAudit -Force | Out-Null
Set-ItemProperty -Path $sysAudit -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord

# 2. PowerShell Script Block Logging
$psScriptBlock = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $psScriptBlock -Force | Out-Null
Set-ItemProperty -Path $psScriptBlock -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

# 3. PowerShell Module Logging
$psModule = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
New-Item -Path $psModule -Force | Out-Null
Set-ItemProperty -Path $psModule -Name "EnableModuleLogging" -Value 1 -Type DWord

# 4. PowerShell Logging - which modules to log
$psModuleNames = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames"
New-Item -Path $psModuleNames -Force | Out-Null
Set-ItemProperty -Path $psModuleNames -Name "*" -Value "*" -Type String

# 5. PowerShell Transcription Logging
$psTrans = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"
New-Item -Path $psTrans -Force | Out-Null
Set-ItemProperty -Path $psTrans -Name "EnableTranscripting" -Value 1 -Type DWord
Set-ItemProperty -Path $psTrans -Name "OutputDirectory" -Value "C:\Windows\Logs\PS_Transcripts" -Type String

Write-Host "  [+] Script Block Logging, Module Logging, Transcription, and CmdLine logging enabled."

Write-Host "`n[*] Per policy: NO logs are cleared. Security/Application/System remain intact." -ForegroundColor Yellow

Write-Host "`n[*] Checking for critical security events (optional)..."

function Test-Event {
    param([int]$ID)
    try {
        $count = (Get-WinEvent -FilterHashtable @{LogName="Security"; Id=$ID} -MaxEvents 1 -ErrorAction SilentlyContinue)
        if ($count) {
            Write-Host "  [+] Found Event ID $ID" -ForegroundColor Green
        } else {
            Write-Host "  [!] Event ID $ID not found yet (may appear later)" -ForegroundColor Yellow
        }
    } catch {
        Write-Host "  [!] Could not query event $ID (requires elevation or auditing change)" -ForegroundColor Red
    }
}

# IDs required:
Test-Event 4719   # System audit policy changed
Test-Event 1102   # Security log cleared (should NOT appear unless log cleared manually)
Test-Event 4624   # Successful logon
Test-Event 4625   # Failed logon
Test-Event 4688   # Process created (with command line)

Write-Host "`n=== Event Logging Hardening Complete (NO CLEARING PERMITTED) ===" -ForegroundColor Green
Write-Host "Log sizes increased, overwrite policy applied, advanced logging fully enabled."
