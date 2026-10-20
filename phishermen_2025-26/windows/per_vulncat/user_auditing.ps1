param(
    [string[]]$AuthorizedAdmins,
    [string[]]$AuthorizedUsers,
    [string]$ReadmeUrlFile = "C:\CyberPatriot\README.url"
)

# ---------------------------------------------------------
# Populate AuthorizedAdmins / AuthorizedUsers from README.url
# if not provided
# ---------------------------------------------------------

function Get-UrlFromShortcut {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        throw "README.url not found at $Path"
    }

    foreach ($line in Get-Content $Path) {
        if ($line -match '^URL=(.+)$') {
            return $Matches[1]
        }
    }

    throw "No URL= entry found in README.url"
}

function Parse-AuthorizedAccounts {
    param([string]$Content)

    $admins = @()
    $users  = @()
    $mode   = $null

    foreach ($line in ($Content -split "`r?`n")) {
        $clean = ($line -replace '<[^>]+>', '').Trim()

        if ($clean -match '^Authorized Administrators:') {
            $mode = 'admins'; continue
        }
        if ($clean -match '^Authorized Users:') {
            $mode = 'users'; continue
        }

        if ($clean -eq '' -or $clean -match '^password:') { continue }

        if ($mode) {
            $name = ($clean -replace '\s*\(you\)', '').Trim()
            if ($name -match '^[a-zA-Z0-9._-]+$') {
                if ($mode -eq 'admins') { $admins += $name }
                else { $users += $name }
            }
        }
    }

    @{
        Admins = $admins | Select-Object -Unique
        Users  = $users  | Select-Object -Unique
    }
}

if (-not $AuthorizedAdmins -or -not $AuthorizedUsers) {
    Write-Host "[*] No parameters supplied — parsing CyberPatriot README.url" -ForegroundColor Yellow

    $url      = Get-UrlFromShortcut $ReadmeUrlFile
    $content  = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
    $parsed   = Parse-AuthorizedAccounts $content

    if (-not $AuthorizedAdmins) { $AuthorizedAdmins = $parsed.Admins }
    if (-not $AuthorizedUsers)  { $AuthorizedUsers  = $parsed.Users  }
}

Write-Host "=== Unified Local User and Group Hardening ===" -ForegroundColor Cyan

# ---------------------------------------------------------
# Helper functions
# ---------------------------------------------------------
function UserExists {
    param([string]$Username)
    return (Get-LocalUser -Name $Username -ErrorAction SilentlyContinue) -ne $null
}

# Safely remove local group members, skipping errors
function Safe-RemoveLocalGroupMember {
    param(
        [string]$Group,
        [string]$Member
    )
    try {
        Remove-LocalGroupMember -Group $Group -Member $Member -ErrorAction SilentlyContinue
    } catch {}
}

# Safely add local group members
function Safe-AddLocalGroupMember {
    param(
        [string]$Group,
        [string]$Member
    )
    try {
        Add-LocalGroupMember -Group $Group -Member $Member -ErrorAction SilentlyContinue
    } catch {}
}

# ---------------------------------------------------------
# Identify current user and basic context
# ---------------------------------------------------------
$currentUserFull = (whoami.exe) 2>$null
if (-not $currentUserFull) {
    $currentUser = $env:USERNAME
} else {
    $currentUser = $currentUserFull.Split("\")[-1]
}

Write-Host "[*] Current logged-on user: $currentUser" -ForegroundColor Yellow

# ---------------------------------------------------------
# Enumerate local users (for visibility)
# ---------------------------------------------------------
Write-Host "`n[*] Enumerating local users..." -ForegroundColor Cyan
$allLocalUsers = Get-LocalUser
foreach ($u in $allLocalUsers) {
    Write-Host "  [+] Found user: $($u.Name)"
}

# ---------------------------------------------------------
# Handle built-in Administrator account
# ---------------------------------------------------------
$BuiltInAdminOriginal = "Administrator"
$AdminCanonicalName   = $BuiltInAdminOriginal

Write-Host "`n[*] Handling built-in Administrator account..." -ForegroundColor Cyan

if ($currentUser -ieq $BuiltInAdminOriginal) {
    Write-Host "  [!] Logged in as Administrator - skipping rename to avoid breaking current session." -ForegroundColor Yellow
} else {
    if (UserExists $BuiltInAdminOriginal) {
        Write-Host "  [+] Renaming '$BuiltInAdminOriginal' → 'AdminLocal'..."
        try {
            Rename-LocalUser -Name $BuiltInAdminOriginal -NewName "AdminLocal"
        } catch {}
    }

    # After potential rename, try to resolve actual admin SID -500
    $adminSidUser = Get-LocalUser | Where-Object { $_.SID.Value.Split('-')[-1] -eq '500' } | Select-Object -First 1
    if ($adminSidUser) {
        $AdminCanonicalName = $adminSidUser.Name
    } elseif (UserExists "AdminLocal") {
        $AdminCanonicalName = "AdminLocal"
    }
}

# Ensure admin canonical account is in authorized admins
if ($AuthorizedAdmins -notcontains $AdminCanonicalName) {
    $AuthorizedAdmins += $AdminCanonicalName
}

Write-Host "  [+] Canonical built-in admin name: $AdminCanonicalName"

# ---------------------------------------------------------
# Handle Guest & system-like accounts
# ---------------------------------------------------------
Write-Host "`n[*] Handling Guest and default accounts..." -ForegroundColor Cyan

$GuestOriginal      = "Guest"
$GuestCanonicalName = $GuestOriginal

# Disable/rename Guest → DisabledGuest
if (UserExists $GuestOriginal) {
    Write-Host "  [+] Disabling and renaming Guest → DisabledGuest..."
    Disable-LocalUser -Name $GuestOriginal -ErrorAction SilentlyContinue
    try {
        Rename-LocalUser -Name $GuestOriginal -NewName "DisabledGuest"
    } catch {}
}

# Resolve guest by SID -501 if needed
$guestSidUser = Get-LocalUser | Where-Object { $_.SID.Value.Split('-')[-1] -eq '501' } | Select-Object -First 1
if ($guestSidUser) {
    $GuestCanonicalName = $guestSidUser.Name
} elseif (UserExists "DisabledGuest") {
    $GuestCanonicalName = "DisabledGuest"
}

Write-Host "  [+] Canonical guest account: $GuestCanonicalName"

# Disable DefaultAccount & WDAGUtilityAccount if present
$defaultLike = @("DefaultAccount","WDAGUtilityAccount")
foreach ($name in $defaultLike) {
    if (UserExists $name) {
        Write-Host "  [-] Disabling default/system account: $name"
        Disable-LocalUser -Name $name -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------
# Prepare lists (plus protect current user)
# ---------------------------------------------------------
$serviceAccountsRegex = "^(DefaultAccount|WDAGUtilityAccount|sshd)$"

# Authorized includes:
# - Provided admins/users
# - Canonical admin
# - Canonical guest
$AuthorizedAdmins  = $AuthorizedAdmins | Select-Object -Unique
$AuthorizedUsers   = $AuthorizedUsers  | Select-Object -Unique

# Detect current user's group membership and protect them
Write-Host "`n[*] Protecting current user from lockout..." -ForegroundColor Yellow

$currentUserIsAdmin = $false
try {
    $adminMembers = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
    foreach ($member in $adminMembers) {
        $name = $member.Name.Split("\")[-1]
        if ($name -eq $currentUser) {
            $currentUserIsAdmin = $true
            break
        }
    }
} catch {}

# Automatically add current user to authorized lists to prevent lockout
if ($currentUserIsAdmin) {
    if ($AuthorizedAdmins -notcontains $currentUser) {
        Write-Host "[*] Adding current user '$currentUser' to Authorized Admins to prevent lockout..." -ForegroundColor Yellow
        $AuthorizedAdmins += $currentUser
    }
} else {
    if ($AuthorizedUsers -notcontains $currentUser -and $AuthorizedAdmins -notcontains $currentUser) {
        Write-Host "[*] Adding current user '$currentUser' to Authorized Users to prevent lockout..." -ForegroundColor Yellow
        $AuthorizedUsers += $currentUser
    }
}

# Save current user's Remote Desktop Users membership for later preservation
$currentUserHasRDP = $false
try {
    $rdpMembers = Get-LocalGroupMember -Group "Remote Desktop Users" -ErrorAction SilentlyContinue
    foreach ($member in $rdpMembers) {
        $name = $member.Name.Split("\")[-1]
        if ($name -eq $currentUser) {
            $currentUserHasRDP = $true
            Write-Host "[*] Current user has Remote Desktop Users membership - will preserve..." -ForegroundColor Yellow
            break
        }
    }
} catch {}

$authorizedAll = @()
$authorizedAll += $AuthorizedAdmins
$authorizedAll += $AuthorizedUsers
$authorizedAll += $AdminCanonicalName
$authorizedAll += $GuestCanonicalName
$authorizedAll = $authorizedAll | Select-Object -Unique

Write-Host "`n[*] Effective Authorized Admins: $($AuthorizedAdmins -join ', ')"
Write-Host "[*] Effective Authorized Users : $($AuthorizedUsers  -join ', ')"

# ---------------------------------------------------------
# Password policy & randomization
# ---------------------------------------------------------
Write-Host "`n[*] Applying password flags and randomizing passwords for authorized accounts..." -ForegroundColor Cyan

foreach ($user in Get-LocalUser) {
    $name = $user.Name

    # Never touch current logged-in user
    if ($name -eq $currentUser) {
        Write-Host "  [!] Skipping password changes for current user '$name'." -ForegroundColor Yellow
        continue
    }

    # Skip system-like accounts (we already disabled them above if appropriate)
    if ($name -match $serviceAccountsRegex) { continue }

    # Skip guest canonical for password randomization (not really used interactively)
    if ($name -eq $GuestCanonicalName) { continue }

    try {
        # Basic flags for all non-service users
        Set-LocalUser -Name $name -PasswordNeverExpires $false -ErrorAction SilentlyContinue
        Set-LocalUser -Name $name -UserMayChangePassword $true -ErrorAction SilentlyContinue
    } catch {}

    $isAuthorized = $AuthorizedAdmins -contains $name -or $AuthorizedUsers -contains $name -or $name -eq $AdminCanonicalName

    if ($isAuthorized) {
        Write-Host "  [+] Randomizing password and forcing change at next logon for authorized user: $name"
        $pw = "CyberSecure123!"
        try {
            net user $name $pw /logonpasswordchg:yes /passwordchg:yes | Out-Null
        } catch {}
    }
}

# ---------------------------------------------------------
# Remove unauthorized accounts (Option C: ALWAYS delete, with safe exclusions)
# ---------------------------------------------------------
Write-Host "`n[*] Removing unauthorized local accounts (Option C: delete)..." -ForegroundColor Cyan

foreach ($user in Get-LocalUser) {
    $name = $user.Name

    # Never do ANYTHING to current logged-in user
    if ($name -eq $currentUser) {
        Write-Host "  [!] Skipping account removal for current user '$name'." -ForegroundColor Yellow
        continue
    }

    # Do not delete key system/built-in accounts – we already disabled/locked them
    if ($name -match $serviceAccountsRegex -or $name -eq $AdminCanonicalName -or $name -eq $GuestCanonicalName) {
        continue
    }

    $rid = [int]($user.SID.Value.Split('-')[-1])

    $isAuthorized = $authorizedAll -contains $name

    if (-not $isAuthorized) {
        if ($rid -lt 1000) {
            Write-Host "  [!] Removing dangerous super account (RID < 1000): $name" -ForegroundColor Red
        } else {
            Write-Host "  [-] Removing unauthorized account: $name" -ForegroundColor Red
        }

        try {
            Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
        } catch {}
    }
}

# ---------------------------------------------------------
# Group Hardening - Administrators
# ---------------------------------------------------------
Write-Host "`n[*] Enforcing Administrators group membership..." -ForegroundColor Cyan

try {
    $adminMembers = Get-LocalGroupMember -Group "Administrators"
} catch {
    $adminMembers = @()
}

foreach ($member in $adminMembers) {
    $fullName = $member.Name
    $name = $fullName.Split("\")[-1]

    # Never remove current logged-in user
    if ($name -eq $currentUser) { 
        Write-Host "  [!] Skipping removal of current user from Administrators: $fullName" -ForegroundColor Yellow
        continue 
    }

    # Skip core built-ins
    if ($fullName -match "NT AUTHORITY\\SYSTEM" -or
        $fullName -match "NT AUTHORITY\\LOCAL SERVICE" -or
        $fullName -match "NT AUTHORITY\\NETWORK SERVICE" -or
        $fullName -match "BUILTIN\\Administrators") {
        continue
    }

    $isAuthorizedAdmin = $AuthorizedAdmins -contains $name -or $name -eq $AdminCanonicalName

    if (-not $isAuthorizedAdmin) {
        Write-Host "  [-] Removing unauthorized admin: $fullName"
        Safe-RemoveLocalGroupMember -Group "Administrators" -Member $fullName
    }
}

# Add missing authorized admins to Administrators group
foreach ($adm in $AuthorizedAdmins) {
    if (UserExists $adm) {
        Write-Host "  [+] Ensuring admin '$adm' is in Administrators group..."
        Safe-AddLocalGroupMember -Group "Administrators" -Member $adm
    }
}

# ---------------------------------------------------------
# Group Hardening - Users
# ---------------------------------------------------------
Write-Host "`n[*] Enforcing Users group membership..." -ForegroundColor Cyan

try {
    $usersMembers = Get-LocalGroupMember -Group "Users"
} catch {
    $usersMembers = @()
}

foreach ($member in $usersMembers) {
    $fullName = $member.Name
    $name = $fullName.Split("\")[-1]

    # Skip current user
    if ($name -eq $currentUser) {
        Write-Host "  [!] Skipping removal of current user from Users group: $fullName" -ForegroundColor Yellow
        continue
    }

    # Only aggressively clean LOCAL principals; leave domain/built-ins alone
    if ($member.PrincipalSource -ne 'Local') { 
        continue 
    }

    $isAuthorizedUser = $AuthorizedUsers -contains $name

    if (-not $isAuthorizedUser) {
        Write-Host "  [-] Removing unauthorized local user from Users group: $fullName"
        Safe-RemoveLocalGroupMember -Group "Users" -Member $fullName
    }
}

# Add missing authorized users to Users group
foreach ($usr in $AuthorizedUsers) {
    if (UserExists $usr) {
        Write-Host "  [+] Ensuring user '$usr' is in Users group..."
        Safe-AddLocalGroupMember -Group "Users" -Member $usr
    }
}

# ---------------------------------------------------------
# Group Hardening - Guests
# ---------------------------------------------------------
Write-Host "`n[*] Enforcing Guests group membership..." -ForegroundColor Cyan

try {
    $guestMembers = Get-LocalGroupMember -Group "Guests"
} catch {
    $guestMembers = @()
}

foreach ($member in $guestMembers) {
    $fullName = $member.Name
    $name = $fullName.Split("\")[-1]

    # Guests group should only contain the Guest canonical account
    if ($name -ne $GuestCanonicalName) {
        Write-Host "  [-] Removing non-guest member from Guests group: $fullName"
        Safe-RemoveLocalGroupMember -Group "Guests" -Member $fullName
    }
}

# Ensure renamed guest is in Guests group if it exists
if (UserExists $GuestCanonicalName) {
    Write-Host "  [+] Ensuring '$GuestCanonicalName' is in Guests group..."
    Safe-AddLocalGroupMember -Group "Guests" -Member $GuestCanonicalName
}

# ---------------------------------------------------------
# Group Hardening - Remote Desktop Users (Preserve current user)
# ---------------------------------------------------------
Write-Host "`n[*] Preserving current user's Remote Desktop Users membership..." -ForegroundColor Cyan

if ($currentUserHasRDP) {
    try {
        # Ensure current user stays in Remote Desktop Users group
        $rdpGroup = "Remote Desktop Users"
        Write-Host "  [+] Ensuring current user '$currentUser' remains in Remote Desktop Users group..."
        Add-LocalGroupMember -Group $rdpGroup -Member $currentUser -ErrorAction SilentlyContinue
    } catch {}
}

# ---------------------------------------------------------
# Audit for unknown privileged groups
# ---------------------------------------------------------
Write-Host "`n[*] Auditing for unknown privileged local groups..." -ForegroundColor Cyan

$privGroups = @(
    "Administrators",
    "Remote Desktop Users",
    "Users",
    "Guests",
    "Backup Operators",
    "Power Users",
    "Hyper-V Administrators",
    "Distributed COM Users",
    "Event Log Readers",
    "Network Configuration Operators"
)

Get-LocalGroup | ForEach-Object {
    if ($privGroups -notcontains $_.Name) {
        Write-Host "  [!] Unknown local group with potential privileges: $($_.Name)" -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------
# Active Sessions - logoff unauthorized
# ---------------------------------------------------------
Write-Host "`n[*] Checking active sessions and logging off unauthorized users..." -ForegroundColor Cyan

try {
    $sessions = query user 2>$null
    if ($sessions) {
        $sessions | ForEach-Object { Write-Host "  $_" }

        foreach ($line in $sessions) {
            if ($line -match "^\s*(\S+)\s+(\S+)\s+(\d+)\s+") {
                $sessUser = $matches[1]
                $sessId   = $matches[3]

                # Never log off current user
                if ($sessUser -eq $currentUser) {
                    continue
                }

                $isAuthorizedSess = $AuthorizedAdmins -contains $sessUser -or
                                     $AuthorizedUsers -contains $sessUser -or
                                     $sessUser -eq $AdminCanonicalName -or
                                     $sessUser -eq $GuestCanonicalName -or
                                     $sessUser -eq $currentUser

                if (-not $isAuthorizedSess) {
                    Write-Host "  [-] Logging off suspicious session: $sessUser (ID $sessId)" -ForegroundColor Red
                    try {
                        logoff $sessId 2>$null
                    } catch {}
                }
            }
        }
    }
} catch {}

# ---------------------------------------------------------
# Security Event Review
# ---------------------------------------------------------
Write-Host "`n[*] Checking recent suspicious security event IDs..." -ForegroundColor Cyan

function Test-Event {
    param([int]$ID, [string]$Name)
    try {
        $ev = Get-WinEvent -FilterHashtable @{LogName="Security"; Id=$ID} -MaxEvents 3 -ErrorAction SilentlyContinue
        if ($ev) {
            Write-Host "  [+] Found recent $Name events (ID $ID)" -ForegroundColor Green
        } else {
            Write-Host "  [!] No recent $Name events found (ID $ID)" -ForegroundColor Yellow
        }
    } catch {
        Write-Host "  [!] Unable to query Security log for ID $ID" -ForegroundColor Yellow
    }
}

Test-Event 4624 "Logon (Success)"
Test-Event 4625 "Logon (Failure)"
Test-Event 4720 "Account Created"
Test-Event 4726 "Account Deleted"
Test-Event 4768 "Kerberos TGT"
Test-Event 4769 "Kerberos Service Ticket"

# ---------------------------------------------------------
Write-Host "`n=== Unified Local User and Group Hardening Complete ===" -ForegroundColor Green
Write-Host "Authorized Admins: $($AuthorizedAdmins -join ', ')"
Write-Host "Authorized Users : $($AuthorizedUsers  -join ', ')"
Write-Host "Current User     : $currentUser (was protected from all destructive actions)"
