# Discover identities used by services and scheduled tasks on this machine.
# This is not a domain-wide inventory: callers must confirm dependencies on
# other machines before offering changes to domain account flags.
function Get-ADLocalIdentityEvidence {
    param([scriptblock]$Resolve = {
        param([string]$Identity)
        $sid = switch -Regex ($Identity) {
            '^(LocalSystem|SYSTEM|NT AUTHORITY\\SYSTEM)$' { 'S-1-5-18'; break }
            '^(LocalService|LOCAL SERVICE|NT AUTHORITY\\LOCAL SERVICE)$' { 'S-1-5-19'; break }
            '^(NetworkService|NETWORK SERVICE|NT AUTHORITY\\NETWORK SERVICE)$' { 'S-1-5-20'; break }
            '^S-1-\d+(?:-\d+)+$' { $Identity; break }
            default { ([Security.Principal.NTAccount]$Identity).Translate([Security.Principal.SecurityIdentifier]).Value }
        }
        if ($sid -notin @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
            $users = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "SID='$sid'" -ErrorAction Stop)
            if ($users.Count -ne 1 -or "$($users[0].SID)" -ne $sid) { throw 'Identity is not a uniquely verified user.' }
        }
        return $sid
    })
    $complete = $true; $names = @(); $sids = @()
    try {
        $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        $principals = @()
        foreach ($service in $services) {
            if ([string]::IsNullOrWhiteSpace($service.StartName)) { $complete = $false; continue }
            $principals += "$($service.StartName)".Trim()
        }
        foreach ($task in $tasks) {
            if (-not $task.Principal -or [string]::IsNullOrWhiteSpace($task.Principal.UserId) -or
                "$($task.Principal.LogonType)" -in @('Group', '4') -or -not [string]::IsNullOrWhiteSpace($task.Principal.GroupId)) {
                $complete = $false; continue
            }
            $principals += "$($task.Principal.UserId)".Trim()
        }
        foreach ($identity in ($principals | Select-Object -Unique)) {
            $names += (($identity -split '@')[0] -split '\\')[-1]
            try {
                $sid = & $Resolve $identity
                if (-not $sid -or "$sid" -notmatch '^S-1-\d+(?:-\d+)+$') { throw 'Unresolved identity.' }
                $sids += "$sid"
            } catch { $complete = $false }
        }
    } catch { $complete = $false }
    [pscustomobject]@{ Complete = $complete; Names = @($names | Select-Object -Unique); Sids = @($sids | Select-Object -Unique) }
}

# Local discovery does not cover other domain computers. A caller must still
# request a separate operator confirmation for domain-wide dependencies.
function Test-ADAccountChangeEligible {
    param($Evidence, [string]$Name, [string]$Sid, [string[]]$ProtectedNames, [bool]$HasSPN, [string]$Description)
    if (-not $Evidence.Complete -or -not $Name -or -not $Sid -or
        $Sid -notmatch '^S-1-\d+(?:-\d+)+$' -or $Sid -match '-(500|501|502|503|504)$' -or
        $Name -in $ProtectedNames -or $Name -in $Evidence.Names -or $Sid -in $Evidence.Sids -or $HasSPN -or
        "$Name $Description" -match '(?i)magistrate|scoring|cyber ?patriot|\bccs\b|aeacus|phocus|sarpedon') { return $false }
    return $true
}

Export-ModuleMember -Function Get-ADLocalIdentityEvidence, Test-ADAccountChangeEligible
