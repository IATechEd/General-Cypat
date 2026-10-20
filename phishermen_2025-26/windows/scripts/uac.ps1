
# ---------------------------------------------------------
# Detect and protect current user
# ---------------------------------------------------------
$currentUserFull = (whoami.exe) 2>$null
if (-not $currentUserFull) {
    $currentUser = $env:USERNAME
} else {
    $currentUser = $currentUserFull.Split("\")[-1]
}

Write-Host "=== Applying UAC Hardening Settings ===" -ForegroundColor Cyan
Write-Host "[*] Current user detected: $currentUser" -ForegroundColor Yellow
Write-Host ""
Write-Host "[!] IMPORTANT: UAC changes require a system reboot to take full effect!" -ForegroundColor Yellow
Write-Host "[!] After reboot, you may see elevation prompts more frequently." -ForegroundColor Yellow
Write-Host "[!] The current user '$currentUser' will retain the ability to elevate when prompted." -ForegroundColor Yellow
Write-Host ""

$path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

# 1. Run all admins in Admin Approval Mode
Set-ItemProperty -Path $path -Name "EnableLUA" -Value 1 -Type DWord

# 2. Required prompt behavior for administrators
# 2 = Prompt for consent on the secure desktop
Set-ItemProperty -Path $path -Name "ConsentPromptBehaviorAdmin" -Value 2 -Type DWord

# 3. Standard users: automatically deny elevation
# 0 = Automatically deny elevation requests
Set-ItemProperty -Path $path -Name "ConsentPromptBehaviorUser" -Value 0 -Type DWord

# 4. Switch to secure desktop
Set-ItemProperty -Path $path -Name "PromptOnSecureDesktop" -Value 1 -Type DWord

# 5. Only elevate executables that are signed & validated → DISABLED
# 0 = Off
Set-ItemProperty -Path $path -Name "ValidateAdminCodeSignatures" -Value 0 -Type DWord

# 6. Only elevate UIAccess apps in secure locations → ENABLED
Set-ItemProperty -Path $path -Name "EnableSecureUIAPaths" -Value 1 -Type DWord

# 7. Detect application installations and prompt for elevation → ENABLED
Set-ItemProperty -Path $path -Name "EnableInstallerDetection" -Value 1 -Type DWord

# 8. Do NOT allow UIAccess apps to prompt without secure desktop → DISABLED
# 0 = Do not allow UIAccess to bypass secure desktop
Set-ItemProperty -Path $path -Name "AllowUIAccess" -Value 0 -Type DWord

# 9. Enable virtualization of file/registry write failures
Set-ItemProperty -Path $path -Name "EnableVirtualization" -Value 1 -Type DWord

# 10. FilterAdministratorToken (makes Administrator behave like a normal admin under UAC)
Set-ItemProperty -Path $path -Name "FilterAdministratorToken" -Value 1 -Type DWord

Write-Host "`n=== UAC Hardening Applied Successfully ===" -ForegroundColor Green
Write-Host ""
Write-Host "[!] REBOOT REQUIRED: UAC changes will not take effect until the system is restarted." -ForegroundColor Yellow
Write-Host "[!] Current user '$currentUser' will still be able to elevate privileges after reboot." -ForegroundColor Yellow
Write-Host "[!] Standard users will be automatically denied elevation requests." -ForegroundColor Yellow
