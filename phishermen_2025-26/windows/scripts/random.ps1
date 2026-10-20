Write-Host "DO NOT RUN THIS SCRIPT UNLESS YOU HAVE ANSWERED ALL OF THE FORENSICS QUESTIONS!!!! Press enter to confirm"
Read-Host
Write-Host "This script will harden your system. Press enter to confirm."
Read-Host
# Set terminal background to black and text to green
$host.ui.RawUI.BackgroundColor = "Black"
$host.ui.RawUI.ForegroundColor = "Green"
Clear-Host

# Maximize the PowerShell window
Add-Type @"
    using System;
    using System.Runtime.InteropServices;
    public class Window {
        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    }
"@
$hwnd = (Get-Process -Id $pid).MainWindowHandle
[Window]::ShowWindow($hwnd, 3) # 3 = SW_MAXIMIZE

# Increase the font size
$console = $host.UI.RawUI
$fontSize = 36
$console.FontSize = New-Object System.Management.Automation.Host.Size($fontSize, $fontSize)
Install-Module -Name WriteAscii -Scope CurrentUser -ErrorAction SilentlyContinue
Write-Ascii -fore rainbow -back black "Hawkeye Hardener (C Phisherman 2024)"

Write-Host "Starting hardening process..."
$checkProhibited = Read-Host "Do you want to check for prohibited files and list them for manual deletion? (y/n)"
if ($checkProhibited -eq 'y') {
    $prohibitedExtensions = @("*.mp3", "*.mp4", "*.jpg", "*.png", "*.exe", "*.bat")
    $foundFiles = Get-ChildItem -Path "C:\Users\*" -Include $prohibitedExtensions -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'Background' }

    if ($foundFiles) {
        Write-Host "Prohibited files found:"
        foreach ($file in $foundFiles) {
            Write-Host $file.FullName
        }
        $deleteConfirmation = Read-Host "Do you want to delete these files? (y/n)"
        if ($deleteConfirmation -eq 'y') {
            foreach ($file in $foundFiles) {
                try {
                    Remove-Item -Path $file.FullName -Force;
                    Write-Host "Deleted: $($file.FullName)"
                } catch {
                    Write-Host "Failed to delete: $($file.FullName)"
                }
            }
        } else {
            Write-Host "File deletion skipped."
        }
    } else {
        Write-Host "No prohibited files found."
    }
} else {
    Write-Host "Prohibited files check skipped."
}

Write-Host "Max password age set to 60 days"
net accounts /maxpwage:60 
Write-Host "Account lockout threshold set to 5 attempts"
net accounts /lockoutthreshold:5
Write-Host "Password must meet complexity requirements"
# Export current security policy
secedit /export /cfg C:\secpol.cfg

# Update Password Complexity setting
(Get-Content C:\secpol.cfg) -replace "PasswordComplexity = 0", "PasswordComplexity = 1" | Set-Content C:\secpol.cfg

# Apply the updated security policy
secedit /configure /db C:\Windows\Security\local.sdb /cfg C:\secpol.cfg /areas SECURITYPOLICY

# Remove the temporary security policy file
Remove-Item C:\secpol.cfg -Force

# Set minimum password length
net accounts /minpwlen:12
Write-Host "Password history set to 7 passwords"
net accounts /uniquepw:7

# net accounts /lockoutduration:30
# net accounts /lockoutwindow:30
# net accounts /forcelogoff:15
# net accounts /passwordchg:30


# Set UAC prompt to the highest level
Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ConsentPromptBehaviorAdmin' -Value 2
Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'PromptOnSecureDesktop' -Value 1

# Start Windows Update service
Start-Service -Name wuauserv

Write-Host "If you have already ran this script ignore the errors that have to do with the admin. This is because the admin has already been renamed."
Start-Sleep -Seconds 2
# Disable and rename Administrator account
$admin = Get-LocalUser -Name "Administrator"
$randomAdminName = "Admin_" + ([Guid]::NewGuid().ToString().Substring(0,8))
Disable-LocalUser -Name $admin.Name
Rename-LocalUser -Name $admin.Name -NewName $randomAdminName

# Disable and rename Guest account
$guest = Get-LocalUser -Name "Guest"
$randomGuestName = "Guest_" + ([Guid]::NewGuid().ToString().Substring(0,8))
Disable-LocalUser -Name $guest.Name
Rename-LocalUser -Name $guest.Name -NewName $randomGuestName

# # Configure Delivery Optimization to download at full speed
# Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\DeliveryOptimization" -Name "DODownloadMode" -Value 0

# # Exclude feature updates and build updates
# $UpdateSession = New-Object -ComObject Microsoft.Update.Session
# $UpdateSearcher = $UpdateSession.CreateUpdateSearcher()
# $UpdateSearcher.ServerSelection = 3 # 3 = Microsoft Update
# $UpdateSearcher.IncludePotentiallySupersededUpdates = $false
# $searchResult = $UpdateSearcher.Search("Type='Software' AND IsInstalled=0 AND IsHidden=0 AND AutoSelectOnWebSites=1 AND CategoryIDs <> 'e0789628-ce08-4437-be74-2495b842f43b'")

# # Install updates excluding feature and build updates
# $UpdatesToInstall = New-Object -ComObject Microsoft.Update.UpdateColl
# foreach ($Update in $searchResult.Updates) {
#     if ($Update.Title -notmatch "Feature Update" -and $Update.Title -notmatch "Build Update") {
#         $UpdatesToInstall.Add($Update) | Out-Null
#     }
# }

# Block all incoming connections
Write-Host "Blocking all incoming connections in domain profile"
netsh advfirewall set domainprofile firewallpolicy blockinboundalways,allowoutbound
Write-Host "Blocking all incoming connections in private profile"
netsh advfirewall set privateprofile firewallpolicy blockinboundalways,allowoutbound
Write-Host "Blocking all incoming connections in public profile"
netsh advfirewall set publicprofile firewallpolicy blockinboundalways,allowoutbound
Write-Host "Enable firewall protection"
netsh.exe advfirewall set allprofiles state on
# if ($UpdatesToInstall.Count -gt 0) {
#     $UpdateInstaller = $UpdateSession.CreateUpdateInstaller()
#     $UpdateInstaller.Updates = $UpdatesToInstall
#     $InstallationResult = $UpdateInstaller.Install()
#     Write-Host "Installation Result: " $InstallationResult.ResultCode
# } else {
#     Write-Host "No applicable updates found."
# }

Write-Host "Limit local use of blank passwords to console only"
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Lsa" -Name "LimitBlankPasswordUse" -Value 1

Write-Host "Do not allow anonymous enumeration of SAM accounts"
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -Value 1



Write-Host "Configuring Audit Policies as per stronger recommendations"

# Account Logon
Write-Host "Enabling Audit Credential Validation (Success and Failure)"
AuditPol /set /subcategory:"Credential Validation" /success:enable /failure:enable

Write-Host "Enabling Audit Kerberos Authentication Service (Success and Failure)"
AuditPol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable

Write-Host "Enabling Audit Kerberos Service Ticket Operations (Success and Failure)"
AuditPol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable

Write-Host "Enabling Audit Other Account Logon Events (Success and Failure)"
AuditPol /set /subcategory:"Other Account Logon Events" /success:enable /failure:enable

# Account Management
Write-Host "Enabling Audit Computer Account Management (Success and Failure)"
AuditPol /set /subcategory:"Computer Account Management" /success:enable /failure:enable

Write-Host "Enabling Audit Other Account Management Events (Success and Failure)"
AuditPol /set /subcategory:"Other Account Management Events" /success:enable /failure:enable

Write-Host "Enabling Audit Security Group Management (Success and Failure)"
AuditPol /set /subcategory:"Security Group Management" /success:enable /failure:enable

Write-Host "Enabling Audit User Account Management (Success and Failure)"
AuditPol /set /subcategory:"User Account Management" /success:enable /failure:enable

# Detailed Tracking
Write-Host "Enabling Audit DPAPI Activity (Success and Failure)"
AuditPol /set /subcategory:"DPAPI Activity" /success:enable /failure:enable

Write-Host "Enabling Audit Process Creation (Success and Failure)"
AuditPol /set /subcategory:"Process Creation" /success:enable /failure:enable

# Logon and Logoff
Write-Host "Enabling Audit Account Lockout (Success and Failure)"
AuditPol /set /subcategory:"Account Lockout" /success:enable /failure:enable

Write-Host "Enabling Audit IPsec Main Mode (Success and Failure)"
AuditPol /set /subcategory:"IPsec Main Mode" /success:enable /failure:enable

Write-Host "Enabling Audit Logoff (Success and Failure)"
AuditPol /set /subcategory:"Logoff" /success:enable /failure:enable

Write-Host "Enabling Audit Logon (Success and Failure)"
AuditPol /set /subcategory:"Logon" /success:enable /failure:enable

Write-Host "Enabling Audit Other Logon/Logoff Events (Success and Failure)"
AuditPol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable

Write-Host "Enabling Audit Special Logon (Success and Failure)"
AuditPol /set /subcategory:"Special Logon" /success:enable /failure:enable

# Policy Change
Write-Host "Enabling Audit Audit Policy Change (Success and Failure)"
AuditPol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable

Write-Host "Enabling Audit Authentication Policy Change (Success and Failure)"
AuditPol /set /subcategory:"Authentication Policy Change" /success:enable /failure:enable

Write-Host "Enabling Audit MPSSVC Rule-Level Policy Change (Success and Failure)"
AuditPol /set /subcategory:"Filtering Platform Policy Change" /success:enable /failure:enable

# System
Write-Host "Enabling Audit IPsec Driver (Success and Failure)"
AuditPol /set /subcategory:"IPsec Driver" /success:enable /failure:enable

Write-Host "Enabling Audit Security State Change (Success and Failure)"
AuditPol /set /subcategory:"Security State Change" /success:enable /failure:enable

Write-Host "Enabling Audit Security System Extension (Success and Failure)"
AuditPol /set /subcategory:"Security System Extension" /success:enable /failure:enable

Write-Host "Enabling Audit System Integrity (Success and Failure)"
AuditPol /set /subcategory:"System Integrity" /success:enable /failure:enable

Write-Host "Disable AutoPlay for all users"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -Value 255

Write-Host "Configure Windows SmartScreen to warn or block"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" -Name "SmartScreenEnabled" -Value "Warn"

Write-Host "Enable SmartScreen for Windows and Microsoft Edge"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" -Name "SmartScreenEnabled" -Value "RequireAdmin"
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer" -Name "SmartScreenEnabled" -Value "RequireAdmin"

Write-Host "Enable SmartScreen logging"
New-Item -Path "HKLM:\Software\Policies\Microsoft\Windows\System" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1
Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\System" -Name "SmartScreenEnableLogging" -Value 1

# $defaultShares = @("C$", "D$", "ADMIN$", "PRINT$", "IPC$")
# $shares = Get-SmbShare

# foreach ($share in $shares) {
#     if (-not ($defaultShares -contains $share.Name)) {
#         Remove-SmbShare -Name $share.Name -Force
#         Write-Host "Removed unauthorized share: $($share.Name)"
#     }
# }


Write-Host "Enable Controlled Folder Access"
Set-MpPreference -EnableControlledFolderAccess Enabled

# Export current security settings to a temporary configuration file
$cfgPath = "$env:TEMP\secconfig.cfg"
secedit.exe /export /cfg $cfgPath

# Define the desired user SIDs for "Create global objects"
$seCreateGlobalPrivilege = @(
    "S-1-5-32-544",  # Administrators
    "S-1-5-19",       # LOCAL SERVICE
    "S-1-5-20",       # NETWORK SERVICE
    "S-1-5-6"         # SERVICE
)

# Create the privilege string
$privilegeValue = $seCreateGlobalPrivilege -join ','

# Read the configuration file
$config = Get-Content $cfgPath

# Update the SeCreateGlobalPrivilege line
$config = $config -replace '^SeCreateGlobalPrivilege\s*=\s*.*', "SeCreateGlobalPrivilege = $privilegeValue"

# Write the updated configuration back to the file
Set-Content -Path $cfgPath -Value $config

# Apply the updated security settings
secedit.exe /configure /db secedit.sdb /cfg $cfgPath /overwrite

# Clean up the temporary configuration file
Remove-Item $cfgPath

# Configure Attack Surface Reduction rules
Write-Host "Configuring Attack Surface Reduction rules... These may bring errors... do not worry"
Start-Sleep -Seconds 5



# Modes: 0 = Disabled, 1 = Enabled, 2 = AuditMode
$ASRMode = @("Disabled", "Enabled", "AuditMode"); 

# The new configuration to set
$ASRconfig = @(
    [PSCustomObject] @{ GUID = "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550";
                        Description = "Block executable content from email client and webmail";
                        Mode = 1; }

    [PSCustomObject] @{ GUID = "D4F940AB-401B-4EFC-AADC-AD5F3C50688A";
                        Description = "Block Office applications from creating child processes";
                        Mode = 1; }

    [PSCustomObject] @{ GUID = "3B576869-A4EC-4529-8536-B80A7769E899";
                        Description = "Block Office applications from creating executable content";
                        Mode = 1; }
	
    [PSCustomObject] @{ GUID = "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84";
                        Description = "Block Office applications from injecting code into other processes";
                        Mode = 1; }
	
    [PSCustomObject] @{ GUID = "D3E037E1-3EB8-44C8-A917-57927947596D";
                        Description = "Block JavaScript or VBScript from launching downloaded executable content";
                        Mode = 1; }
	
    [PSCustomObject] @{ GUID = "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC";
                        Description = "Block execution of potentially obfuscated scripts";
                        Mode = 1; }

    [PSCustomObject] @{ GUID = "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B";
                        Description = "Block Win32 API calls from Office macro";
                        Mode = 1; }
	
    [PSCustomObject] @{ GUID = "01443614-cd74-433a-b99e-2ecdc07bfc25";
                        Description = "Block executable files from running unless they meet a prevalence, age, or trusted list criteria";
                        Mode = 0; }
	
    [PSCustomObject] @{ GUID = "c1db55ab-c21a-4637-bb3f-a12568109d35";
                        Description = "Use advanced protection against ransomware";
                        Mode = 0; }

    [PSCustomObject] @{ GUID = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
                        Description = "Block credential stealing from the Windows local security authority subsystem (lsass.exe)";
                        Mode = 0; }	
	
    [PSCustomObject] @{ GUID = "d1e49aac-8f56-4280-b9ba-993a6d77406c";
                        Description = "Block process creations originating from PSExec and WMI commands";
                        Mode = 2; }	

    [PSCustomObject] @{ GUID = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4";
                        Description = "Block untrusted and unsigned processes that run from USB";
                        Mode = 2; }	
)
	
$ASRconfig | foreach { $_.Mode = $ASRMode[$_.Mode] }


Write-Host "Checking current System Configuration for configured Attack surface reduction rules (and comparing to new desired Mode):"
$ASRstate = new-object system.collections.arraylist
$myConfig = Get-MpPreference; 
for ($i=0; $i -lt $myConfig.AttackSurfaceReductionRules_Ids.count; $i++) {
    $new = $ASRstate.Add([PSCustomObject] @{ 
                            GUID = $myConfig.AttackSurfaceReductionRules_Ids[$i]; 
                            Description = ($ASRconfig | Where {$_.GUID -like $myConfig.AttackSurfaceReductionRules_Ids[$i]}).Description; 
                            CurrentMode = $ASRMode[$myConfig.AttackSurfaceReductionRules_Actions[$i]]; 
                            DesiredMode = ($ASRconfig | Where {$_.GUID -like $myConfig.AttackSurfaceReductionRules_Ids[$i]}).Mode; })
}
$ASRstate | Format-Table

Write-Host "Enabling Windows Defender Exploit Guard Attack surface reduction rules"
$ASRConfig | Format-Table

$ASRconfig | foreach { Add-MpPreference -AttackSurfaceReductionRules_Ids $_.GUID -AttackSurfaceReductionRules_Actions $_.Mode }

Write-Host "Configure Exploit Protection Settings"

Write-Host "Enable Data Execution Prevention (DEP)"
Set-ProcessMitigation -System -Enable DEP
Write-Host "Enable Force randomization for images (Mandatory ASLR)"
Set-ProcessMitigation -System -Enable ASLR -ForceRelocateImages Enable

Write-Host "Enable Bottom-up ASLR"
Set-ProcessMitigation -System -Enable ASLR -BottomUp Enable

Write-Host "Enable High-entropy ASLR"
Set-ProcessMitigation -System -Enable ASLR -HighEntropyVA Enable

Write-Host "Enable Validate exception chains"
Set-ProcessMitigation -System -Enable SEHOP Enable

Write-Host "Enable Validate heap integrity"
Set-ProcessMitigation -System -Enable HeapTermination Enable

Write-Host "Enable PUA protection"
Set-MpPreference -PUAProtection Enabled

# Ask the user if Remote Assistance should be disabled
$remoteAssistance = Read-Host "Do you want to disable Remote Assistance? (y/n)"
if ($remoteAssistance -eq 'y') {
    Write-Host "Disabling Remote Assistance..."
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowToGetHelp" -Value 0
} elseif ($remoteAssistance -eq 'n') {
    Write-Host "Enabling Remote Assistance..."
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowToGetHelp" -Value 1
} else {
    Write-Host "Invalid input. Skipping Remote Assistance configuration."
}

# Ask if the FTP service should be stopped
$ftpService = Read-Host "Do you want to disable the FTP service? (y/n)"
if ($ftpService -eq 'y') {
    Write-Host "Stopping and deleting FTP service..."
    if (Get-Service -Name ftpsvc -ErrorAction SilentlyContinue) {
        Stop-Service -Name ftpsvc -Force -ErrorAction SilentlyContinue
        sc.exe delete ftpsvc
    } else {
        Write-Host "FTP service is not installed."
    }
} elseif ($ftpService -eq 'n') {
    Write-Host "Enabling FTP service..."
    if (Get-Service -Name ftpsvc -ErrorAction SilentlyContinue) {
        Set-Service -Name ftpsvc -StartupType Automatic
        Start-Service -Name ftpsvc -ErrorAction SilentlyContinue
    } else {
        Write-Host "FTP service is not installed."
    }
} else {
    Write-Host "Invalid input. Skipping FTP service configuration."
}

# Ask if the Telnet service should be stopped
$telnetService = Read-Host "Do you want to disable the Telnet service? (y/n)"
if ($telnetService -eq 'y') {
    Write-Host "Stopping and deleting Telnet service..."
    if (Get-Service -Name TlntSvr -ErrorAction SilentlyContinue) {
        Stop-Service -Name TlntSvr -Force -ErrorAction SilentlyContinue
        sc.exe delete TlntSvr
    } else {
        Write-Host "Telnet service is not installed."
    }
} elseif ($telnetService -eq 'n') {
    Write-Host "Enabling Telnet service..."
    if (Get-Service -Name TlntSvr -ErrorAction SilentlyContinue) {
        Set-Service -Name TlntSvr -StartupType Automatic
        Start-Service -Name TlntSvr -ErrorAction SilentlyContinue
    } else {
        Write-Host "Telnet service is not installed."
    }
} else {
    Write-Host "Invalid input. Skipping Telnet service configuration."
}

# Ask if RDP should be disabled
$rdpSetting = Read-Host "Do you want to disable RDP? (y/n)"
if ($rdpSetting -eq 'y') {
    Write-Host "Disabling Remote Desktop..."
    Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 1
} elseif ($rdpSetting -eq 'n') {
    Write-Host "Enabling Remote Desktop with Network Level Authentication..."
    Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1
    # Set require use of specific security layer for remote RDP connections to enabled
    New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name 'SecurityLayer' -Value 2
} else {
    Write-Host "Invalid input. Skipping RDP configuration."
}

$wwwpService = Read-Host "Do you want to disable the World Wide Web Publishing service? (y stop disable remove n dont disable)"
if ($wwwpService -eq 'y') {
    Write-Host "Stopping, disabling, and removing World Wide Web Publishing service..."
    if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) {
        Stop-Service -Name W3SVC -Force -ErrorAction SilentlyContinue
        Set-Service -Name W3SVC -StartupType Disabled
        sc.exe delete W3SVC
    } else {
        Write-Host "World Wide Web Publishing service is not installed."
    }
} elseif ($wwwpService -eq 'n') {
    Write-Host "Skipping World Wide Web Publishing service configuration."
} else {
    Write-Host "Invalid input. Skipping World Wide Web Publishing service configuration."
}
$confirm = Read-Host "Do you want to set passwords for other users? (y/n)"
if ($confirm -eq 'y') {
    $CurrentUser = $env:USERNAME
    $Users = Get-LocalUser | Where-Object { $_.Name -ne $CurrentUser }
    
    foreach ($user in $Users) {
        if (-not $user.PasswordRequired -or -not $user.PasswordComplexity) {
            try {
                $securePassword = ConvertTo-SecureString "CyberP@tri0t123!!" -AsPlainText -Force
                Set-LocalUser -Name $user.Name -Password $securePassword
                Write-Host "Password set for user: $($user.Name)"
            } catch {
                Write-Host "Failed to set password for user: $($user.Name)"
            }
        }
    }
} else {
    Write-Host "Skipping password configuration for other users."
}

# # Define the list of applications to remove
# $appsToRemove = @("TeamViewer", "netcat", "npcap", "Wireshark", "NetStumbler")

# # Define registry paths to search for installed applications
# $registryPaths = @(
#     "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
#     "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
# )

# foreach ($app in $appsToRemove) {
#     $appUninstall = foreach ($path in $registryPaths) {
#         Get-ItemProperty -Path $path -ErrorAction SilentlyContinue |
#         Where-Object { $_.DisplayName -like "*$app*" }
#     }

#     if ($appUninstall) {
#         foreach ($program in $appUninstall) {
#             Write-Host "Uninstalling $($program.DisplayName)..."
#             $uninstallString = $program.UninstallString
#             if ($uninstallString) {
#                 # Split the uninstall string into executable path and arguments
#                 $exePath, $uninstallArgs = $uninstallString -split ' ', 2
#                 $exePath = $exePath.Trim('"')

#                 try {
#                     Start-Process -FilePath $exePath -ArgumentList $uninstallArgs -Wait -NoNewWindow
#                     Write-Host "$($program.DisplayName) has been uninstalled."
#                 } catch {
#                     Write-Host "Failed to uninstall $($program.DisplayName)."
#                 }
#             } else {
#                 Write-Host "No uninstall string found for $($program.DisplayName)."
#             }
#         }
#     } else {
#         Write-Host "$app is not installed."
#     }
# }

# # Define the list of target applications
# $targetApps = @("Mozilla Firefox", "Mozilla Thunderbird", "Chrome", "Java", "Tiled", "Inkscape", "GIMP")

# # Get the list of installed applications filtered by target applications
# $apps = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, `
#                     HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | `
#     Where-Object { $_.DisplayName -in $targetApps } | `
#     Select-Object DisplayName, UninstallString | `
#     Sort-Object DisplayName

# $downloadPath = "$env:TEMP\Installers"

# if (-not (Test-Path $downloadPath)) {
#     New-Item -Path $downloadPath -ItemType Directory -Force
# }

# foreach ($app in $apps) {
#     $installer = Join-Path $downloadPath "$($app.DisplayName).exe"
#     if (-not (Test-Path $installer)) {
#         Write-Host "Downloading $($app.DisplayName)..."
#         # Define the download URL based on application
#         switch ($app.DisplayName) {
#             "Mozilla Firefox" { $url = "https://download.mozilla.org/?product=firefox-latest&os=win64&lang=en-US" }
#             "Mozilla Thunderbird" { $url = "https://download.mozilla.org/?product=tb-latest&os=win64&lang=en-US" }
#             "Chrome" { $url = "https://dl.google.com/chrome/install/375.126/chrome_installer.exe" }
#             "Java" { $url = "https://javadl.oracle.com/webapps/download/AutoDL?BundleId=244652_89d678f2be164786b292527658ca1605" }
#             "Tiled" { $url = "https://github.com/mapeditor/tiled/releases/download/1.8.9/tiled-1.8.9-win64.zip" }
#             "Inkscape" { $url = "https://media.inkscape.org/dl/resources/file/Inkscape-1.1-x64.exe" }
#             "GIMP" { $url = "https://download.gimp.org/mirror/pub/gimp/v2.10/windows/gimp-2.10.30-setup.exe" }
#             default { $url = "" }
#         }
#         if ($url) {
#             Invoke-WebRequest -Uri $url -OutFile $installer
#         } else {
#             Write-Host "No download URL defined for $($app.DisplayName). Skipping."
#             continue
#         }
#     }
#     Write-Host "Installing $($app.DisplayName)..."
#     Start-Process -FilePath $installer -ArgumentList "/silent" -Verb RunAs -Wait
# }

# Ensure Windows Defender is enabled
Write-Host "Enabling Windows Defender Antivirus..."
Set-MpPreference -DisableRealtimeMonitoring $false

Write-Host "Ensuring Windows Firewall service is running and set to automatic startup..."
Set-Service -Name 'MpsSvc' -StartupType Automatic
Start-Service -Name 'MpsSvc'

# Update Windows Defender definitions
Write-Host "Updating Windows Defender definitions..."
Update-MpSignature

# Run a full system scan
# Write-Host "Starting a squick system scan with Windows Defender..."
# Start-MpScan -ScanType QuickScan

# Enable all real-time protection features
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableOnAccessProtection $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisablePrivacyMode $false

# Enable cloud-based protection and automatic sample submission
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent SendSafeSamples

# Enable automatic updates for Defender
Set-MpPreference -SignatureUpdateInterval 0

# Ensure Windows Defender Antivirus service is running
Set-Service -Name WinDefend -StartupType Automatic
Start-Service -Name WinDefend

# Update Defender definitions
Update-MpSignature

# Enable Controlled Folder Access
Set-MpPreference -EnableControlledFolderAccess Enabled

# Enable exploit protection settings
Set-MpPreference -EnableNetworkProtection Enabled

# Enable Control-flow Enforcement Technology (CET)
bcdedit /set {current} CETCOMPATMODE ENABLE

# Disable SMBv1
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol

# Disable NetBIOS over TCP/IP
Set-NetBTSetting -NetBiosEnabled 0

# Disable LLMNR
Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0

# Disable WPAD
Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "EnableAutoProxyResultCache" -Value 0

# Enable the Application Identity service
Set-Service -Name AppIDSvc -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service -Name AppIDSvc -ErrorAction SilentlyContinue

# Create a default AppLocker policy allowing all files
$policy = New-AppLockerPolicy -DefaultRule -RuleType All

# Export the policy to XML (if needed)
$policy | Export-AppLockerPolicy -Path ".\appcontrolpol.xml" -Xml

# Apply the AppLocker policy
Set-AppLockerPolicy -Policy $policy -Enforce -ErrorAction SilentlyContinue

Write-Host "AppLocker policy has been configured and enforced."

Write-Host "Enabling updates for other Microsoft products..."
Set-ItemProperty -Path 'HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'AllowMUUpdateService' -Value 1 -Type DWord

Write-Host "Disabling autoplay completely..."
Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -Value 255 -Type DWord

Write-Host "Clearing virtual memory page file at shutdown..."
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name 'ClearPageFileAtShutdown' -Value 1 -Type DWord

Write-Host "Enabling SmartScreen filter..."
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'SmartScreenEnabled' -Value 'RequireAdmin' -Type String

Write-Host "Enabling RDP Network Level Authentication..."
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -Type DWord

Write-Host "Disabling Routing and Remote Access service..."
Set-Service -Name 'RemoteAccess' -StartupType Disabled -ErrorAction SilentlyContinue
Stop-Service -Name 'RemoteAccess' -Force -ErrorAction SilentlyContinue

Write-Host "Disabling Net.TCP Port Sharing service..."
Set-Service -Name 'NetTcpPortSharing' -StartupType Disabled -ErrorAction SilentlyContinue
Stop-Service -Name 'NetTcpPortSharing' -Force -ErrorAction SilentlyContinue

# Import required module
Import-Module -Name SecurityPolicyDsc -ErrorAction SilentlyContinue

# Define a helper function to set registry values
function Set-RegistryValue {
    param (
        [string]$Path,
        [string]$Name,
        [string]$Value,
        [string]$Type = "String"
    )
    Write-Host "Setting Registry: Path='$Path', Name='$Name', Value='$Value', Type='$Type'"
    New-Item -Path $Path -Force | Out-Null
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
}

# Account lockout policies
Write-Host "Configuring Account Lockout Policies..."

Write-Host "Setting Account lockout duration to 15 minutes..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'LockoutDuration = .+', 'LockoutDuration = 15' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

Write-Host "Setting Account lockout threshold to 10 invalid logon attempts..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'LockoutBadCount = .+', 'LockoutBadCount = 10' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

Write-Host "Setting Reset account lockout counter after to 15 minutes..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'ResetLockoutCount = .+', 'ResetLockoutCount = 15' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

# Password policies
Write-Host "Configuring Password Policies..."

Write-Host "Setting Enforce password history to 24 passwords remembered..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'PasswordHistorySize = .+', 'PasswordHistorySize = 24' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

Write-Host "Setting Minimum password length to 14 characters..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'MinimumPasswordLength = .+', 'MinimumPasswordLength = 14' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

Write-Host "Enabling Password must meet complexity requirements..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'PasswordComplexity = .+', 'PasswordComplexity = 1' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

Write-Host "Disabling Store passwords using reversible encryption..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'ClearTextPassword = .+', 'ClearTextPassword = 0' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

# Security Options
Write-Host "Configuring Security Options..."

Write-Host "Limiting local account use of blank passwords to console logon only..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'LimitBlankPasswordUse' -Value 1 -Type DWord

Write-Host "Forcing audit policy subcategory settings to override audit policy category settings..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -Value 1 -Type DWord

Write-Host "Setting Domain member: Digitally encrypt or sign secure channel data (always)..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters' -Name 'RequireSignOrSeal' -Value 1 -Type DWord

Write-Host "Setting Domain member: Digitally encrypt secure channel data (when possible)..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SealSecureChannel' -Value 1 -Type DWord

Write-Host "Setting Domain member: Digitally sign secure channel data (when possible)..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SignSecureChannel' -Value 1 -Type DWord

Write-Host "Ensuring Domain member: Disable machine account password changes is set to Disabled..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters' -Name 'DisablePasswordChange' -Value 0 -Type DWord

Write-Host "Setting Domain member: Maximum machine account password age to 30 days..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters' -Name 'MaximumPasswordAge' -Value 30 -Type DWord

Write-Host "Requiring strong (Windows 2000 or later) session key..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters' -Name 'RequireStrongKey' -Value 1 -Type DWord

Write-Host "Setting Machine inactivity limit to 900 seconds..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs' -Value 900 -Type DWord

Write-Host "Setting Smart card removal behavior to Lock Workstation..."
Set-RegistryValue -Path 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'ScRemoveOption' -Value 1 -Type DWord

Write-Host "Setting Microsoft network client: Digitally sign communications (always)..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters' -Name 'RequireSecuritySignature' -Value 1 -Type DWord

Write-Host "Disabling Send unencrypted password to third-party SMB servers..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters' -Name 'EnablePlainTextPassword' -Value 0 -Type DWord

Write-Host "Setting Microsoft network server: Digitally sign communications (always)..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters' -Name 'RequireSecuritySignature' -Value 1 -Type DWord

Write-Host "Disabling Allow anonymous SID/Name translation..."
secedit /export /cfg temp.cfg
(gc temp.cfg) -replace 'LSAAnonymousNameLookup = .+', 'LSAAnonymousNameLookup = 0' | Out-File temp.cfg -Encoding Unicode
secedit /configure /db secedit.sdb /cfg temp.cfg /areas SECURITYPOLICY
Remove-Item temp.cfg

Write-Host "Enabling Do not allow anonymous enumeration of SAM accounts..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'RestrictAnonymousSAM' -Value 1 -Type DWord

Write-Host "Enabling Do not allow anonymous enumeration of SAM accounts and shares..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'RestrictAnonymous' -Value 1 -Type DWord

Write-Host "Restricting anonymous access to Named Pipes and Shares..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters' -Name 'RestrictNullSessAccess' -Value 1 -Type DWord

Write-Host "Restricting clients allowed to make remote calls to SAM..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'RestrictRemoteSAM' -Value "O:BAG:BAD:(A;;RC;;;BA)" -Type String

Write-Host "Disabling Allow LocalSystem NULL session fallback..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0' -Name 'allownullsessionfallback' -Value 0 -Type DWord

Write-Host "Enabling Do not store LAN Manager hash value on next password change..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'NoLMHash' -Value 1 -Type DWord

Write-Host "Setting LAN Manager authentication level to Send NTLMv2 response only. Refuse LM & NTLM..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel' -Value 5 -Type DWord

Write-Host "Setting LDAP client signing requirements to Negotiate signing..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\LDAP' -Name 'LDAPClientIntegrity' -Value 1 -Type DWord

Write-Host "Setting Minimum session security for NTLM SSP based clients..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0' -Name 'NTLMMinClientSec' -Value 537395200 -Type DWord

Write-Host "Setting Minimum session security for NTLM SSP based servers..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0' -Name 'NTLMMinServerSec' -Value 537395200 -Type DWord

Write-Host "Strengthening default permissions of internal system objects..."
Set-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Control\Session Manager' -Name 'ProtectionMode' -Value 1 -Type DWord

# User Account Control Settings
Write-Host "Configuring User Account Control Settings..."

Write-Host "Enabling Admin Approval Mode for the Built-in Administrator account..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'FilterAdministratorToken' -Value 1 -Type DWord

Write-Host "Setting Behavior of the elevation prompt for administrators to Prompt for consent..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ConsentPromptBehaviorAdmin' -Value 2 -Type DWord

Write-Host "Setting Behavior of the elevation prompt for standard users to Automatically deny elevation requests..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ConsentPromptBehaviorUser' -Value 0 -Type DWord

Write-Host "Enabling Detect application installations and prompt for elevation..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableInstallerDetection' -Value 1 -Type DWord

Write-Host "Enabling Only elevate UIAccess applications that are installed in secure locations..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableSecureUIAPaths' -Value 1 -Type DWord

Write-Host "Enabling Run all administrators in Admin Approval Mode..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -Value 1 -Type DWord

Write-Host "Enabling Virtualize file and registry write failures to per-user locations..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableVirtualization' -Value 1 -Type DWord

Write-Host "Security baseline configuration is complete."

Write-Host "Do you want to test the automatic hardening of Firefox? (y/n) NOTE: this will not break anything."
$hardenFirefox = Read-Host

if ($hardenFirefox -eq 'y') {
    # Define the user.js settings for Firefox hardening
    $userJsFilePath = ".\user.js"
    $userJsContent | Add-Content -Path $userJsFilePath -Encoding ASCII
    
    Write-Host "Do you want to apply the hardening settings to Firefox? (y/n)"
    $applySettings = Read-Host
    
    if ($applySettings -eq 'y') {
        # Get the Firefox profiles.ini file path
        $profilesIniPath = "$env:APPDATA\Mozilla\Firefox\profiles.ini"
        
        # Check if profiles.ini exists
        if (Test-Path -Path $profilesIniPath) {
            # Read profiles.ini
            $profilesIni = Get-Content -Path $profilesIniPath
            $profilePath = ""
        
            # Find the default profile path
            for ($i = 0; $i -lt $profilesIni.Length; $i++) {
                if ($profilesIni[$i] -match "^\[Profile") {
                    $isDefault = $false
                    for ($j = $i + 1; $j -lt $profilesIni.Length; $j++) {
                        if ($profilesIni[$j] -match "^\[") {
                            break
                        }
                        if ($profilesIni[$j] -match "^Default=1") {
                            $isDefault = $true
                        }
                        if ($profilesIni[$j] -match "^Path=(.*)$") {
                            $path = $Matches[1]
                        }
                    }
                    if ($isDefault) {
                        $profilePath = $path
                        break
                    }
                }
            }
        
            if ($profilePath) {
                $firefoxProfilePath = Join-Path -Path "$env:APPDATA\Mozilla\Firefox" -ChildPath $profilePath
                $userJsFilePath = Join-Path -Path $firefoxProfilePath -ChildPath "user.js"
                # Write the hardening settings to user.js
                $userJsContent | Out-File -FilePath $userJsFilePath -Encoding ASCII
                Write-Host "user.js has been created in the Firefox profile directory."
            } else {
                Write-Host "Could not determine the default Firefox profile path."
            }
        } else {
            Write-Host "Firefox profiles.ini not found. Ensure Firefox is installed."
        }
    } else {
        Write-Host "Firefox hardening skipped."
    }
} else {
    Write-Host "Firefox hardening test skipped."
}
Write-Host "Chrome hardening is not yet implemented..."
Write-Host "Hardening complete. Do you want to restart the system? (y/n) NOTE: DO NOT RESTART IF WINDOWS UPDATES ARE NOT DONE!!!!1!!!1!1!1111!!!!!"

.\Write-AsciiMotd.ps1
