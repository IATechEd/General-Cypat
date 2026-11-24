$script:LogFile = $null
$script:Unattended = $false
$script:DryRun = $false

function Set-LogFile {
	param([Parameter(Mandatory)][string]$Path)
	$dir = Split-Path -Parent $Path
	if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false | Out-Null }
	$script:LogFile = $Path
}

function Write-Log {
	param(
		[Parameter(Mandatory)][ValidateSet('Info', 'Warn', 'Error')][string]$Level,
		[Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Message
	)
	$text = $Message -join ' '
	$line = '[{0}] {1}: {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpper(), $text
	switch ($Level) {
		'Info' { Write-Host $text -ForegroundColor Cyan }
		'Warn' { Write-Warning $text }
		'Error' { Write-Error $text -ErrorAction Continue }
	}
	if ($script:LogFile) { Add-Content -Path $script:LogFile -Value $line -WhatIf:$false }
}

function Set-Unattended {
	param([Parameter(Mandatory)][bool]$Enabled)
	$script:Unattended = $Enabled
}

# -WhatIf does not reach functions inside script modules under Windows
# PowerShell 5.1 (a -WhatIf run on a practice image still applied every
# Set-RegistryValue write), so main.ps1 sets this flag explicitly and the
# module functions that change state check it themselves.
function Set-DryRun {
	param([Parameter(Mandatory)][bool]$Enabled)
	$script:DryRun = $Enabled
}

function Test-DryRun { return $script:DryRun }
function Test-Unattended { return $script:Unattended }

function Confirm-Action {
	param([Parameter(Mandatory)][string]$Question)
	# Unattended runs (e.g. a headless VM test harness) have nobody to answer,
	# so every confirm-gated action takes the safe default: No.
	if ($script:Unattended) {
		Write-Log -Level Info "Unattended: answered 'n' to '$Question'."
		return $false
	}
	do {
		$answer = Read-Host "$Question`? [y/n]"
	} until ($answer -match '^[YyNn]$')
	return $answer -match '^[Yy]$'
}

# Categories that depend on a service (Firewall -> mpssvc/BFE, AuditPolicy ->
# EventLog, Defender -> WinDefend) call this first. Images plant those
# services as Disabled, and main.ps1 runs categories alphabetically, so they
# can't rely on Services.ps1 having fixed it already.
# Only called by the required-service path, after an access-denied startup change.
function Test-ServiceAccessDenied {
    param($Record)
    $e = $Record.Exception
    while ($e) {
        if ($e -is [UnauthorizedAccessException] -or
            ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 5) -or
            $e.HResult -eq -2147024891) { return $true }
        $e = $e.InnerException
    }
    return $false
}

function Initialize-ServiceAclPrivilege {
    if (-not ('RequiredServicePrivilege' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public sealed class RequiredServicePrivilege : IDisposable {
    [StructLayout(LayoutKind.Sequential, Pack=1)] struct TP { public uint Count; public long Luid; public uint Attributes; }
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValue(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool all, ref TP state, int size, out TP previous, out int needed);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    IntPtr token; TP previous; bool changed;
    public RequiredServicePrivilege(string name) {
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
        try {
            long luid;
            if (!LookupPrivilegeValue(null, name, out luid)) throw new Win32Exception();
            TP state = new TP { Count=1, Luid=luid, Attributes=2 }; int needed;
            bool ok = AdjustTokenPrivileges(token, false, ref state, Marshal.SizeOf(typeof(TP)), out previous, out needed);
            int error = Marshal.GetLastWin32Error();
            changed = ok;
            if (!ok || error != 0) throw new Win32Exception(error);
        } catch { Dispose(); throw; }
    }
    public void Dispose() {
        if (token == IntPtr.Zero) return;
        if (changed) { TP ignored; int needed; AdjustTokenPrivileges(token, false, ref previous, Marshal.SizeOf(typeof(TP)), out ignored, out needed); }
        CloseHandle(token); token=IntPtr.Zero;
    }
}
'@ -ErrorAction Stop
    }
}

function Save-ServiceAclSnapshot {
    param($Name, $Acl)
    $root = $null
    if (Get-Command Get-StateRoot -ErrorAction SilentlyContinue) {
        try { $root = Get-StateRoot } catch { }
    }
    if (-not $root) { Write-Log -Level Warn 'No state root: service ACL rollback is available only in memory for this operation.'; return }
    $dir = Join-Path $root 'Services'
    New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
    [pscustomobject]@{ Name=$Name; Path="HKLM:\SYSTEM\CurrentControlSet\Services\$Name"; Sddl=$Acl.Sddl; Owner=$Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Start=4 } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir ("service-acl-{0}-{1}.json" -f $Name,[guid]::NewGuid())) -ErrorAction Stop
}

function Set-ServiceKeySecurity {
    param($Name, $Security, [Security.AccessControl.RegistryRights]$Rights)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$Name", [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $Rights)
    if (-not $key) { throw 'Service registry key unavailable.' }
    try { $key.SetAccessControl($Security) } finally { $key.Dispose() }
}

# Native commands are isolated so mock tests never invoke the service controller.
function Get-ServiceObjectSddl {
    param($Name)
    $output = & sc.exe sdshow $Name
    if ($LASTEXITCODE -ne 0) { throw "sc.exe sdshow failed for $Name (exit $LASTEXITCODE)." }
    $sddl = @($output | Where-Object { $_ -match '^D:' })
    if ($sddl.Count -ne 1) { throw 'Service object SDDL unavailable or ambiguous.' }
    return [string]$sddl[0]
}

function Set-ServiceObjectSddl {
    param($Name, $Sddl)
    & sc.exe sdset $Name $Sddl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe sdset failed for $Name (exit $LASTEXITCODE)." }
}

function ConvertFrom-ServiceObjectSddl {
    param($Sddl)
    return [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
}

function Save-ServiceObjectAclSnapshot {
    param($Name, $Sddl, [switch]$RequirePersisted)
    try {
        $root = $null
        if (Get-Command Get-StateRoot -ErrorAction SilentlyContinue) { $root = Get-StateRoot }
        if (-not $root) { throw 'No state root.' }
        $dir = Join-Path $root 'Services'
        New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
        [pscustomobject]@{ Name=$Name; Sddl=$Sddl; Time=(Get-Date -Format o) } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir ("service-object-acl-{0}-{1}.json" -f $Name,[guid]::NewGuid())) -ErrorAction Stop
    } catch {
        if ($RequirePersisted) { throw }
        Write-Log -Level Warn "Service object ACL snapshot unavailable; rollback is memory-only: $($_.Exception.Message)"
    }
}


# Only the explicit low-privilege SID allowlist is eligible. Service identities,
# SYSTEM, administrators and all deny/audit ACEs are consequently untouched.
function Remove-ServiceObjectDangerousRights {
    param([Parameter(Mandatory)][string]$Sddl)
    $descriptor = ConvertFrom-ServiceObjectSddl $Sddl
    $sids = @('S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-4','S-1-5-7')
    $rights = [ordered]@{ GA=0x10000000; GW=0x40000000; WD=0x40000; WO=0x80000; DC=2; SD=0x10000; WP=0x20 }
    $removed = @()
    for ($i = $descriptor.DiscretionaryAcl.Count - 1; $i -ge 0; $i--) {
        $ace = $descriptor.DiscretionaryAcl[$i]
        if ($ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
            $ace.SecurityIdentifier.Value -notin $sids) { continue }
        $hits = @()
        foreach ($right in $rights.Keys) {
            if ($ace.AccessMask -band $rights[$right]) {
                $hits += $right
                $ace.AccessMask = $ace.AccessMask -band (-bnot $rights[$right])
            }
        }
        if ($hits.Count) {
            $removed += [pscustomobject]@{ AceIndex=$i; Sid=$ace.SecurityIdentifier.Value; Rights=$hits }
            if ($ace.AccessMask -eq 0) { $descriptor.DiscretionaryAcl.RemoveAce($i) }
        }
    }
    $updated = $Sddl
    if ($removed.Count) { $updated = $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::All) }
    [pscustomobject]@{ Sddl=$updated; RemovedRights=$removed }
}

function Repair-ServiceObjectDangerousRights {
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]]$Name)
    $candidates = @()
    $services = @(Get-Service -ErrorAction Stop)
    foreach ($svc in $services) {
        if ($Name -and $svc.Name -notin $Name) { continue }
        if ($svc.Name -match 'CSSClient|aeacus|phocus|magistrate|sarpedon' -or
            $svc.DisplayName -match 'CSSClient|aeacus|phocus|magistrate|sarpedon') { continue }
        # Per-user service instances (<Template>_<hex>) are recreated with their template's permissions
        # every session and often reject permission writes: harden the template, not the instance.
        if (-not $Name -and $svc.Name -match '_[0-9a-f]{4,8}$') { continue }
        try {
            $original = Get-ServiceObjectSddl $svc.Name
            $result = Remove-ServiceObjectDangerousRights $original
            if ($result.RemovedRights.Count) {
                $candidates += [pscustomobject]@{ Name=$svc.Name; Original=$original; Updated=$result.Sddl }
            }
        } catch { Write-Log -Level Warn "Cannot inspect service permissions for $($svc.Name): $($_.Exception.Message)" }
    }
    if (-not $candidates.Count) { return }
    $names = ($candidates | ForEach-Object { $_.Name }) -join ', '
    $action = 'Remove dangerous service permissions granted to Everyone/Users'
    if (Test-DryRun) {
        foreach ($item in $candidates) { Write-Host "What if: $action on $($item.Name)" }
        return
    }
    if (-not $PSCmdlet.ShouldProcess($names, $action)) { return }
    if (-not (Confirm-Action "$action on: $names (they can no longer reconfigure or take over those services)")) { return }
    foreach ($item in $candidates) {
        $changed = $false
        try {
            if ((Get-ServiceObjectSddl $item.Name) -cne $item.Original) { throw 'Permissions changed since inspection; retry after review.' }
            Save-ServiceObjectAclSnapshot $item.Name $item.Original -RequirePersisted
            $changed = $true
            Set-ServiceObjectSddl $item.Name $item.Updated
            $actual = ConvertFrom-ServiceObjectSddl (Get-ServiceObjectSddl $item.Name)
            $expected = ConvertFrom-ServiceObjectSddl $item.Updated
            if ($actual.GetSddlForm([Security.AccessControl.AccessControlSections]::All) -cne
                $expected.GetSddlForm([Security.AccessControl.AccessControlSections]::All)) { throw 'Service permissions verification failed.' }
            Write-Log -Level Info "Removed dangerous low-privilege service permissions on $($item.Name)."
        } catch {
            Write-Log -Level Warn "Service permissions repair failed for $($item.Name): $($_.Exception.Message)"
            if ($changed) {
                try { Set-ServiceObjectSddl $item.Name $item.Original }
                catch { Write-Log -Level Warn "Could not restore original service permissions for $($item.Name): $($_.Exception.Message)" }
            }
        }
    }
}

# Null means the object ACL is not the cause. False means do not try another
# repair (declined, unreadable, or failed); true means the service is running.
function Repair-RequiredServiceObjectAcl {
    [CmdletBinding(SupportsShouldProcess)]
    param($Name)
    $original = $null; $changed = $false
    try {
        $original = Get-ServiceObjectSddl $Name
        $descriptor = ConvertFrom-ServiceObjectSddl $original
        $targets = @($descriptor.DiscretionaryAcl | Where-Object {
            $_.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and
            $_.SecurityIdentifier.Value -eq 'S-1-5-32-544' -and
            ($_.AccessMask -band 0x2) -eq 0
        })
        if ($targets.Count -eq 0) { return $null }
        if (Test-DryRun) { Write-Host "What if: Repair required service $Name object ACL"; return $false }
        if (-not $PSCmdlet.ShouldProcess($Name, 'Repair required service object ACL')) { return $false }
        if (-not (Confirm-Action "Repair object permissions on required service $Name")) {
            Write-Log -Level Warn "Required service $Name object ACL repair declined (including unattended mode)."
            return $false
        }
        Save-ServiceObjectAclSnapshot $Name $original
        foreach ($ace in $targets) { $ace.AccessMask = 0xF01FF }
        $updated = $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
        $changed = $true
        Set-ServiceObjectSddl $Name $updated
        Set-Service -Name $Name -StartupType Automatic -ErrorAction Stop
        if (-not (Start-RequiredServiceBounded $Name)) { throw 'Service did not reach Running within 30 seconds.' }
        return $true
    } catch {
        Write-Log -Level Warn "Required service $Name object ACL repair unavailable/failed: $($_.Exception.Message)"
        if ($changed) {
            try { Set-ServiceObjectSddl $Name $original }
            catch { Write-Log -Level Warn "Could not restore $Name original service object SDDL: $_" }
        }
        return $false
    }
}

function Repair-RequiredServiceAcl {
    param($Name)
    $original = $null; $take = $null; $restore = $null; $changed = $false
    try {
        if (Test-DryRun) { Write-Host "What if: Repair required service $Name registry ACL"; return $false }
        if (-not (Confirm-Action "Repair registry permissions on required service $Name")) {
            Write-Log -Level Warn "Required service $Name ACL repair declined (including unattended mode)."
            return $false
        }
        $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
        if ((Get-ItemProperty -LiteralPath $path -Name Start -ErrorAction Stop).Start -ne 4) { throw 'Service registry state is no longer Disabled; repair unavailable.' }
        # -LiteralPath fails on registry keys in Windows PowerShell 5.1 (ItemNotFound); the
        # name was validated against ^[A-Za-z0-9_.-]+$ so -Path has no wildcard risk.
        $original = Get-Acl -Path $path -ErrorAction Stop
        Save-ServiceAclSnapshot $Name $original
        Initialize-ServiceAclPrivilege
        $take = New-Object RequiredServicePrivilege('SeTakeOwnershipPrivilege')
        $restore = New-Object RequiredServicePrivilege('SeRestorePrivilege')
        $admin = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $owner = New-Object Security.AccessControl.RegistrySecurity
        $owner.SetOwner($admin)
        $changed = $true
        Set-ServiceKeySecurity $Name $owner TakeOwnership
        $acl = New-Object Security.AccessControl.RegistrySecurity
        $acl.SetSecurityDescriptorSddlForm($original.Sddl)
        # The service control manager writes this key as SYSTEM; grant SYSTEM what the
        # default ACL gives it (FullControl) on this one key only, not Administrators.
        $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
        $rule = New-Object Security.AccessControl.RegistryAccessRule($system, 'FullControl', 'None', 'None', 'Allow')
        $acl.AddAccessRule($rule)
        Set-ServiceKeySecurity $Name $acl 'ChangePermissions, TakeOwnership'
        Set-Service -Name $Name -StartupType Automatic -ErrorAction Stop
        if (-not (Start-RequiredServiceBounded $Name)) { throw 'Service did not reach Running within 30 seconds.' }
        return $true
    } catch {
        Write-Log -Level Warn "Required service $Name ACL repair unavailable/failed: $($_.Exception.Message)"
        if ($changed -and $original) {
            try {
                Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
            } catch { Write-Log -Level Warn "Could not restore $Name Start: $_" }
            try {
                $rollback = New-Object Security.AccessControl.RegistrySecurity
                $rollback.SetSecurityDescriptorSddlForm($original.Sddl)
                Set-ServiceKeySecurity $Name $rollback 'ChangePermissions, TakeOwnership'
            }
            catch { Write-Log -Level Warn "Could not restore $Name original SDDL/owner: $_" }
        }
        return $false
    } finally {
        if ($restore) { $restore.Dispose() }
        if ($take) { $take.Dispose() }
    }
}

function Start-RequiredServiceBounded {
    param($Name)
    # sc.exe submits the start request without Start-Service's unbounded wait.
    & sc.exe start $Name | Out-Null
    for ($i=0; $i -lt 15; $i++) {
        if ((Get-Service -Name $Name -ErrorAction Stop).Status -eq 'Running') { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Enable-RequiredService {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$Name, [switch]$PassThru)
    foreach ($n in $Name) {
        $ok = $false
        try {
            if ($n -notmatch '^[a-zA-Z0-9_.-]+$') { throw 'Ambiguous service name; exact service key name required.' }
            $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
            if ($null -eq $svc) { continue }
            if ($svc.StartType -ne 'Disabled' -and $svc.Status -eq 'Running') { $ok = $true; continue }
            if (Test-DryRun) { Write-Host "What if: Ensure service $n is Automatic and running"; continue }
            if (-not $PSCmdlet.ShouldProcess($n, 'Enable required service')) { continue }
            $aclRepaired = $false
            if ($svc.StartType -eq 'Disabled') {
                try {
                    Set-Service -Name $n -StartupType Automatic -ErrorAction Stop
                    Write-Log -Level Info "Required service $n was Disabled - set to Automatic."
                } catch {
                    if (-not (Test-ServiceAccessDenied $_)) { throw }
                    $objectResult = Repair-RequiredServiceObjectAcl $n
                    if ($null -eq $objectResult) {
                        if (-not (Repair-RequiredServiceAcl $n)) { continue }
                    } elseif (-not $objectResult) { continue }
                    $aclRepaired = $true
                }
            }
            if ($aclRepaired -or (Start-RequiredServiceBounded $n)) { $ok = $true; Write-Log -Level Info "Started required service $n." }
            else { Write-Log -Level Warn "Required service $n did not reach Running within 30 seconds." }
        } catch {
            Write-Log -Level Warn "Required service $n could not be enabled/started: $($_.Exception.Message)"
        } finally {
            if ($PassThru -and $n) { $ok }
        }
    }
}

# Bound the wait for a normal service stop. A service process can host other
# components even when it is not named svchost; leave a stalled process intact.
# KillIfStuck remains accepted for existing callers, but never forces a kill.
function Stop-ServiceBounded {
	param([Parameter(Mandatory)][string]$Name, [int]$Seconds = 30, [switch]$KillIfStuck)
	$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
	if (-not $svc -or $svc.Status -eq 'Stopped') { return $true }
	sc.exe stop $Name | Out-Null
	for ($i = 0; $i -lt [math]::Ceiling($Seconds / 2) -and (Get-Service -Name $Name).Status -ne 'Stopped'; $i++) { Start-Sleep -Seconds 2 }
	$status = (Get-Service -Name $Name -ErrorAction SilentlyContinue).Status
	if ($status -eq 'Stopped') { return $true }
	Write-Log -Level Warn "$Name did not stop within ${Seconds}s (status: $status); its process was left running for manual review."
	return $false
}

# Installed programs commonly prohibited on images (hacking, remote access,
# P2P, games). Matched on name or publisher (Npcap is "Nmap Project").
function Get-SuspectSoftware {
	$pattern = 'nmap|zenmap|wireshark|npcap|netcat|ncat|hashcat|john the ripper|cain|ophcrack|metasploit|burp|' +
		'angry ip|advanced ip scanner|teamviewer|anydesk|ultraviewer|vnc|ammyy|utorrent|bittorrent|qbittorrent|' +
		'vuze|frostwire|limewire|tor browser|ccleaner|driver ?easy|360|cheat engine|minecraft|steam|' +
		'http file server|rejetto|sharphound|bloodhound|mimikatz|aircrack|ettercap|sqlmap|nikto|pinball|minesweeper|solitaire|freecell|mahjong'
	Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
		'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
		Where-Object { $_.DisplayName -and ($_.DisplayName -match $pattern -or $_.Publisher -match $pattern) } |
		Sort-Object DisplayName -Unique
}

function Test-IsAdministrator {
	$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
	$principal = New-Object Security.Principal.WindowsPrincipal($identity)
	return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Export-ModuleMember -Function Repair-ServiceObjectDangerousRights, Write-Log, Set-LogFile, Set-Unattended, Set-DryRun, Test-DryRun, Test-Unattended, Confirm-Action, Enable-RequiredService, Stop-ServiceBounded, Get-SuspectSoftware, Test-IsAdministrator


# Keep platform readers separate so inventory mapping can be exercised off Windows.
function Read-ServiceRegistry {
    param([string]$Name)
    $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    if (-not $root) { throw 'Service registry is unavailable.' }
    try {
        $names = if ($Name) { @($Name) } else { $root.GetSubKeyNames() }
        foreach ($keyName in $names) {
            $key = $root.OpenSubKey($keyName)
            if (-not $key) { continue }
            try {
                [pscustomobject]@{
                    Name = $keyName
                    Type = $key.GetValue('Type')
                    Start = $key.GetValue('Start')
                    ObjectName = $key.GetValue('ObjectName')
                    DisplayName = $key.GetValue('DisplayName')
                    ImagePath = $key.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                }
            } finally { $key.Dispose() }
        }
    } finally { $root.Dispose() }
}
function Read-ServiceControllers {
    param([string]$Name)
    if ($Name) { Get-Service -Name $Name -ErrorAction Stop }
    else { Get-Service -ErrorAction Stop }
}
function Get-ServiceInventory {
    [CmdletBinding()] param([string]$Name)
    $rows = @(Read-ServiceRegistry -Name $Name)
    $controllers = $null
    $templates = @{}
    foreach ($row in $rows) {
        if (($row.Type -band 0x30) -eq 0) { continue }
        if ($row.Type -band 0x40) { $templates[$row.Name] = $row; continue }
        $display = $row.DisplayName
        if ("$display".StartsWith('@')) {
            $display = (Read-ServiceControllers -Name $row.Name).DisplayName
        }
        [pscustomobject]@{
            Name = $row.Name; DisplayName = $display; PathName = $row.ImagePath
            StartName = $(if ($null -eq $row.ObjectName) { 'LocalSystem' } else { $row.ObjectName })
            StartMode = $(@{2='Auto';3='Manual';4='Disabled'}[[int]$row.Start])
            ServiceType = $(if ($row.Type -band 0x10) { 'Own Process' } else { 'Share Process' })
        }
    }
    if ($Name -and $Name -notmatch '_[0-9a-f]{4,8}$') { return }
    foreach ($controller in @(Read-ServiceControllers -Name $Name)) {
        if ($controller.Name -notmatch '_[0-9a-f]{4,8}$') { continue }
        $templateName = $controller.Name -replace '_[0-9a-f]{4,8}$', ''
        $template = $templates[$templateName]
        if (-not $template) { $template = Read-ServiceRegistry -Name $templateName }
        if (-not $template -or -not ($template.Type -band 0x40) -or -not ($template.Type -band 0x30)) { continue }
        [pscustomobject]@{
            Name = $controller.Name; DisplayName = $controller.DisplayName
            PathName = $template.ImagePath; StartName = ''
            StartMode = $(@{2='Auto';3='Manual';4='Disabled'}[[int]$template.Start])
            ServiceType = $(if ($template.Type -band 0x10) { 'Own Process' } else { 'Share Process' })
        }
    }
}
Export-ModuleMember -Function Get-ServiceInventory
