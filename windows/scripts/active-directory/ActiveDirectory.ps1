[CmdletBinding(SupportsShouldProcess)]
param()

# Active Directory checks - domain controllers only (skipped everywhere else).
#
# - Every check is written to state\<run>\ActiveDirectory\ad-review.csv and
#   the review report.
# - Account-flag and domain-setting fixes that may affect the environment
#   (Kerberos pre-auth, reversible encryption, delegation of admin accounts,
#   machine account quota, anonymous LDAP, Pre-Windows 2000 group) are
#   ASKED first, one prompt per item.
# - Anything that depends on the README or could break the domain - group
#   membership, replication (DCSync) rights, object permissions, delegation
#   on servers, LDAP signing, the Recycle Bin, krbtgt - is report-only.
#
# Uses ADSI/LDAP only (no ActiveDirectory module): the AD cmdlets need the
# AD Web Services service, which images can ship disabled.

$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
if (-not $cs -or $cs.DomainRole -lt 4) {
	Write-Log -Level Info 'Active Directory: not a domain controller - skipped.'
	return
}

Write-Log -Level Info 'Active Directory: checking the domain.'
$outDir = Join-Path (Get-StateRoot) 'ActiveDirectory'
$rows = [System.Collections.Generic.List[object]]::new()

function Add-Check {
	# Records one check; returns $true when it's insecure.
	param([string]$Area, [string]$Object, $Current, [string]$Recommended, [bool]$Insecure, [ValidateSet('Fix', 'Report')][string]$Action = 'Report', [string]$Note = '')
	$rows.Add([pscustomobject]@{
			Area = $Area; Object = $Object; Current = "$Current"; Recommended = $Recommended
			Status = $(if ($Insecure) { 'Insecure' } else { 'OK' }); Action = $(if ($Insecure) { $Action } else { '' }); Note = $Note
		})
	if ($Insecure) { Write-Log -Level Warn "[AD $Area] $Object - $Current (recommended: $Recommended)$(if ($Action -eq 'Report') { ' - review by hand' })" }
	return $Insecure
}

function Invoke-ADFix {
	# One prompt per fix; values travel in -Arguments (a closure can't see
	# this script's helper functions).
	param([string]$Question, [scriptblock]$Action, $Arguments)
	if (Test-DryRun) { Write-Host "What if: $Question"; return }
	if (Test-Unattended) { return }
	if (-not (Confirm-Action $Question)) { return }
	if (-not $PSCmdlet.ShouldProcess('Active Directory', $Question) -or (Test-DryRun)) { return }
	try { & $Action $Arguments; Write-Log -Level Info "[AD] $Question - done." }
	catch { Write-Log -Level Warn "[AD] $Question - failed: $($_.Exception.Message)" }
}

function Find-AD {
	param([string]$Filter, [string[]]$Properties, [string]$Base = $domainDN)
	$searcher = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://$Base", $Filter, $Properties)
	$searcher.PageSize = 1000
	return @($searcher.FindAll())
}

function Get-Prop {
	param($Result, [string]$Name)
	$v = $Result.Properties[$Name.ToLower()]
	if ($v -and $v.Count -gt 0) { return $v[0] }
	return $null
}

function Get-SidString {
	param($Result)
	$bytes = Get-Prop $Result 'objectSid'
	if ($bytes) { return (New-Object Security.Principal.SecurityIdentifier([byte[]]$bytes, 0)).Value }
	return $null
}

function Resolve-Sid {
	param([string]$Sid)
	try { return (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value }
	catch { return $Sid }
}

# Bitwise-AND match on userAccountControl.
function Get-UacFilter { param([int]$Flag) return "(userAccountControl:1.2.840.113556.1.4.803:=$Flag)" }

try {
	$rootDse = [ADSI]'LDAP://RootDSE'
	$domainDN = "$($rootDse.defaultNamingContext)"
	$configDN = "$($rootDse.configurationNamingContext)"
	$domainEntry = [ADSI]"LDAP://$domainDN"
	$domainSid = (New-Object Security.Principal.SecurityIdentifier([byte[]]$domainEntry.Properties['objectSid'].Value, 0)).Value
} catch {
	Write-Log -Level Warn "Active Directory: could not read the directory ($($_.Exception.Message)) - is the AD DS service (NTDS) running? Skipped."
	return
}

#
# Who to leave alone: krbtgt, the scoring engine's accounts and accounts a
# service or scheduled task runs as (same rules as Accounts.ps1).
#
$identityEvidence = Get-ADLocalIdentityEvidence
if (-not $identityEvidence.Complete) {
	Write-Log -Level Warn 'Active Directory: service/task identity discovery incomplete; account flag changes are review-only; review the shared discovery diagnostics above.'
}
$isSystemAccount = {
	param($r)
	$name = "$(Get-Prop $r 'sAMAccountName')"
	(Get-SidString $r) -match '-(501|502|503)$' -or $name -in $identityEvidence.Names -or
	(Get-SidString $r) -in $identityEvidence.Sids -or
	"$name $(Get-Prop $r 'displayName') $(Get-Prop $r 'description')" -match '(?i)magistrate|scoring|cyber ?patriot|\bccs\b|aeacus|phocus|sarpedon'
}
$readmeText = Get-ScenarioReadmeText -NoOpen
$roster = if ($readmeText) { ConvertFrom-ReadmeText -Text $readmeText } else { $null }
$readmeAdmins = @(if ($roster -and $roster.Parsed) { $roster.Administrators })
try { $autoLogin = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop }
catch { $identityEvidence.Complete = $false; Write-Log -Level Warn 'Active Directory: automatic login identity unavailable; account flag changes are review-only.' }
$self = @(@($env:USERNAME, $autoLogin.DefaultUserName, $(if ($roster) { $roster.You })) | Where-Object { $_ } | ForEach-Object { (($_ -split '@')[0] -split '\\')[-1] } | Select-Object -Unique)
if ($self.Count -eq 0) { $identityEvidence.Complete = $false; Write-Log -Level Warn 'Active Directory: current login identity unavailable; account flag changes are review-only.' }
$userProps = 'sAMAccountName', 'distinguishedName', 'userAccountControl', 'objectSid', 'displayName', 'description', 'adminCount',
'servicePrincipalName', 'sIDHistory', 'msDS-AllowedToDelegateTo', 'primaryGroupID', 'pwdLastSet', 'memberOf'
$users = @(Find-AD '(&(objectCategory=person)(objectClass=user))' $userProps)
# Preserve every finding, including protected accounts, in the report.
$normalUsers = @($users)
function Test-ADFlagCandidate {
	param($Account)
	if (-not (Get-Prop $Account 'distinguishedName')) { return $false }
	$spns = $Account.Properties['serviceprincipalname']
	return Test-ADAccountChangeEligible -Evidence $identityEvidence -Name "$(Get-Prop $Account 'sAMAccountName')" `
		-Sid "$(Get-SidString $Account)" -ProtectedNames $self -HasSPN ($null -ne $spns -and $spns.Count -gt 0) `
		-Description "$(Get-Prop $Account 'displayName') $(Get-Prop $Account 'description')"
}

#
# Account flags (ask-first fixes). Each one is scored on several practice
# images, but may affect authentication and service dependencies.
#
function Save-ADAccountSnapshot {
    param($Entry, $Group)
    $snapshot = [ordered]@{ DN="$($Entry.Properties['distinguishedName'].Value)";
        sAMAccountName="$($Entry.Properties['sAMAccountName'].Value)";
        userAccountControl=[int]$Entry.Properties['userAccountControl'].Value;
        primaryGroupID=[int]$Entry.Properties['primaryGroupID'].Value;
        memberOf=@($Entry.Properties['memberOf']);
        sIDHistory=@($Entry.Properties['sIDHistory'] | ForEach-Object { [Convert]::ToBase64String([byte[]]$_) });
        GroupDN=$Group; GroupMembers=@() }
    if ($Group) { $snapshot.GroupMembers = @(([ADSI]"LDAP://$Group").Properties['member']) }
    $dir = Join-Path (Get-StateRoot) 'ActiveDirectory'
    New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
    $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $dir ("account-" + [guid]::NewGuid().ToString() + '.json')) -Encoding UTF8 -ErrorAction Stop
}

$flagChecks = @(
	@{ Flag = 0x400000; Area = 'Kerberos pre-authentication'; Current = 'not required (AS-REP roastable)'; Want = 'required'
		Question = 'Require Kerberos pre-authentication for' }
	@{ Flag = 0x80; Area = 'Reversible encryption'; Current = 'password stored with reversible encryption'; Want = 'off'
		Question = 'Stop storing passwords with reversible encryption for' }
	@{ Flag = 0x20; Area = 'Password not required'; Current = 'account may have an empty password'; Want = 'password required'
		Question = 'Require a password (clear PASSWD_NOTREQD) for' }
	@{ Flag = 0x200000; Area = 'Kerberos DES'; Current = 'DES-only Kerberos encryption'; Want = 'off'
		Question = 'Stop using DES-only Kerberos encryption for' }
)
foreach ($check in $flagChecks) {
	$hits = @($normalUsers | Where-Object { ([int](Get-Prop $_ 'userAccountControl')) -band $check.Flag })
	foreach ($h in $hits) {
		$eligible = Test-ADFlagCandidate $h
		$null = Add-Check $check.Area (Get-Prop $h 'sAMAccountName') $check.Current $check.Want $true $(if ($eligible) { 'Fix' } else { 'Report' }) $(if (-not $eligible) { 'Protected identity or incomplete discovery; review dependencies manually.' } else { '' })
	}
	if ($hits.Count -eq 0) { $null = Add-Check $check.Area 'all users' $check.Want $check.Want $false; continue }
	$hits = @($hits | Where-Object { Test-ADFlagCandidate $_ })
	if ($hits.Count -eq 0) { continue }
	$names = @($hits | ForEach-Object { Get-Prop $_ 'sAMAccountName' })
	if (-not (Confirm-Action "Have you verified that these accounts are not used by services or scheduled tasks on other domain computers: $($names -join ', ')?")) { continue }
	Invoke-ADFix "$($check.Question) $($names -join ', ')" -Arguments @{ DNs = @($hits | ForEach-Object { Get-Prop $_ 'distinguishedName' }); Flag = $check.Flag } -Action {
		param($a)
		foreach ($dn in $a.DNs) {
			try {
			$e = [ADSI]"LDAP://$dn"
			Save-ADAccountSnapshot -Entry $e
			$e.Properties['userAccountControl'].Value = [int]$e.Properties['userAccountControl'].Value -band (-bnot $a.Flag)
			$e.CommitChanges()
            Write-Log -Level Info "[AD] Updated account flags: $dn"
            } catch { Write-Log -Level Warn "[AD] Account flag update failed for ${dn}: $($_.Exception.Message)" }
		}
	}
}

#
# Privileged groups vs README admins (report-only: membership depends on
# the scenario). Found by well-known SID, so localized names don't matter.
#
$privilegedGroups = [ordered]@{
	"$domainSid-512" = 'Domain Admins'; "$domainSid-519" = 'Enterprise Admins'; "$domainSid-518" = 'Schema Admins'
	'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-548' = 'Account Operators'; 'S-1-5-32-549' = 'Server Operators'
	'S-1-5-32-550' = 'Print Operators'; 'S-1-5-32-551' = 'Backup Operators'; "$domainSid-520" = 'Group Policy Creator Owners'
	"$domainSid-526" = 'Key Admins'; "$domainSid-527" = 'Enterprise Key Admins'
}
$groupDNs = @{}
foreach ($sid in $privilegedGroups.Keys) {
	try {
		$g = [ADSI]"LDAP://<SID=$sid>"
		if ($g.Properties['distinguishedName'].Count) { $groupDNs[$sid] = "$($g.Properties['distinguishedName'].Value)" }
	} catch { }
}
$dnsAdmins = Find-AD '(&(objectClass=group)(sAMAccountName=DnsAdmins))' 'distinguishedName' | Select-Object -First 1
if ($dnsAdmins) { $groupDNs['DnsAdmins'] = "$(Get-Prop $dnsAdmins 'distinguishedName')"; $privilegedGroups['DnsAdmins'] = 'DnsAdmins' }

$privilegedUsers = @()
foreach ($key in $groupDNs.Keys) {
	$groupName = $privilegedGroups[$key]
	$groupDN = $groupDNs[$key]
	# Transitive (nested) user members.
	# Everyone is listed here, service and scoring accounts included.
	$members = @(Find-AD "(&(objectCategory=person)(memberOf:1.2.840.113556.1.4.1941:=$groupDN))" 'sAMAccountName', 'objectSid', 'distinguishedName')
	$privilegedUsers += @($members | ForEach-Object { Get-Prop $_ 'distinguishedName' })
	foreach ($m in $members) {
		$name = "$(Get-Prop $m 'sAMAccountName')"
		$builtIn = (Get-SidString $m) -match '-500$'
		$ok = $builtIn -or $name -in $readmeAdmins -or $name -in $self
		$note = if (-not $readmeAdmins) { 'README admins unknown - check by hand' }
		elseif ($ok -and $groupName -in 'Schema Admins', 'Enterprise Admins' -and -not $builtIn) { 'authorized admin, but normally only Administrator needs this group' }
		else { '' }
		$insecure = ($readmeAdmins -and -not $ok) -or ($note -match 'normally only')
		$null = Add-Check 'Privileged group' "$groupName : $name" $(if (-not $readmeAdmins) { 'member' } elseif ($ok) { 'member (authorized admin)' } else { 'member (NOT an authorized admin)' }) 'only README administrators' $insecure 'Report' $note
	}
	# Who manages the group: a delegated manager can change its members.
	$entry = [ADSI]"LDAP://$groupDN"
	$managedBy = "$($entry.Properties['managedBy'].Value)"
	if ($managedBy) {
		$null = Add-Check 'Group managed by' $groupName $managedBy '(nobody)' $true 'Report' 'the manager can add members - clear "Managed By" in dsa.msc unless the README needs it'
	}
}
$privilegedUsers = @($privilegedUsers | Select-Object -Unique)

# Snapshot evidence before each individual mutation. Failure to save prevents the write.
$actionUsers = @(foreach ($u in $users) {
    [pscustomobject]@{ DN="$(Get-Prop $u 'distinguishedName')"; Name="$(Get-Prop $u 'sAMAccountName')";
        DisplayName="$(Get-Prop $u 'displayName')"; Sid="$(Get-SidString $u)";
        Uac=[int](Get-Prop $u 'userAccountControl'); PrimaryGroupId=[int](Get-Prop $u 'primaryGroupID'); HasSPN=($u.Properties['serviceprincipalname'].Count -gt 0);
        Description="$(Get-Prop $u 'description')"; SidHistory=@($u.Properties['sidhistory']) }
})
$actionGroups = @(foreach ($sid in $groupDNs.Keys) {
    if ($sid -match '-(512|518|519)$|^S-1-5-32-544$') {
        $ge = [ADSI]"LDAP://$($groupDNs[$sid])"
        [pscustomobject]@{ Sid=$sid; DN=$groupDNs[$sid]; Members=@($ge.Properties['member']) }
    }
})
foreach ($plan in @(Get-ADAccountActionPlan -Users $actionUsers -Groups $actionGroups -Roster $roster -Evidence $identityEvidence -ProtectedNames $self)) {
    Invoke-ADFix "Verify domain-wide dependencies, then $($plan.Kind) for $($plan.User.Name) $($plan.Group.DN)" -Arguments $plan -Action {
        param($a)
        $e = [ADSI]"LDAP://$($a.User.DN)"
        Save-ADAccountSnapshot -Entry $e -Group $a.Group.DN
        switch ($a.Kind) {
            'ClearSidHistory' {
                # sIDHistory cannot be cleared in one operation (access denied even for Domain Admins);
                # deleting the stored values one by one is allowed.
                foreach ($value in @($e.Properties['sIDHistory'])) { $e.PutEx(4, 'sIDHistory', @(, [byte[]]$value)); $e.SetInfo() }
            }
            'ResetPrimaryGroup' {
                # Membership through primaryGroupID is not in the group's member list. Domain Users (RID 513)
                # is the default primary group; the user must be an explicit member before it can be primary.
                $domainUsers = [ADSI]"LDAP://<SID=$(($a.User.Sid -replace '-\d+$', '') + '-513')>"
                if (-not $domainUsers.Properties['member'].Contains($a.User.DN)) { $domainUsers.Properties['member'].Add($a.User.DN); $domainUsers.CommitChanges() }
                $e.Properties['primaryGroupID'].Value = 513; $e.CommitChanges()
                # Windows turns the former primary group into an explicit membership when the primary
                # group changes, so remove that too or the account stays privileged.
                if ($a.Group.DN) {
                    $former = [ADSI]"LDAP://$($a.Group.DN)"
                    if ($former.Properties['member'].Contains($a.User.DN)) { $former.Properties['member'].Remove($a.User.DN); $former.CommitChanges() }
                }
            }
            'RemoveMember' {
                $g = [ADSI]"LDAP://$($a.Group.DN)"
                if ($g.Properties['member'].Contains($a.User.DN)) { $g.Properties['member'].Remove($a.User.DN); $g.CommitChanges() }
            }
            default { $e.Properties['userAccountControl'].Value = [int]$e.Properties['userAccountControl'].Value -bor 2; $e.CommitChanges() }
        }
    }
}

# Admin delegation changes can affect services and require dependency review.
$delegatableAdmins = @($normalUsers | Where-Object {
		(Get-Prop $_ 'distinguishedName') -in $privilegedUsers -and -not (([int](Get-Prop $_ 'userAccountControl')) -band 0x100000)
	})
foreach ($a in $delegatableAdmins) {
	$eligible = Test-ADFlagCandidate $a
	$null = Add-Check 'Admin delegation' (Get-Prop $a 'sAMAccountName') 'can be delegated' 'sensitive and cannot be delegated' $true $(if ($eligible) { 'Fix' } else { 'Report' }) $(if (-not $eligible) { 'Protected identity or incomplete discovery; review dependencies manually.' } else { '' })
}
$delegatableAdmins = @($delegatableAdmins | Where-Object { Test-ADFlagCandidate $_ })
if ($delegatableAdmins -and (Confirm-Action "Have you verified that these accounts are not used by services or scheduled tasks on other domain computers: $(($delegatableAdmins | ForEach-Object { Get-Prop $_ 'sAMAccountName' }) -join ', ')?")) {
	Invoke-ADFix "Mark admin accounts 'sensitive and cannot be delegated': $(($delegatableAdmins | ForEach-Object { Get-Prop $_ 'sAMAccountName' }) -join ', ')" `
		-Arguments @($delegatableAdmins | ForEach-Object { Get-Prop $_ 'distinguishedName' }) -Action {
		param($dns)
		foreach ($dn in $dns) {
			try {
			$e = [ADSI]"LDAP://$dn"
			Save-ADAccountSnapshot -Entry $e
			$e.Properties['userAccountControl'].Value = [int]$e.Properties['userAccountControl'].Value -bor 0x100000
			$e.CommitChanges()
            Write-Log -Level Info "[AD] Updated account flags: $dn"
            } catch { Write-Log -Level Warn "[AD] Account flag update failed for ${dn}: $($_.Exception.Message)" }
		}
	}
}

#
# Report-only account findings.
#
foreach ($u in $users) {
	$name = "$(Get-Prop $u 'sAMAccountName')"
	$uac = [int](Get-Prop $u 'userAccountControl')
	$dn = "$(Get-Prop $u 'distinguishedName')"
	if ($name -eq 'krbtgt') {
		$set = Get-Prop $u 'pwdLastSet'
		$age = if ($set) { [int]((Get-Date) - [DateTime]::FromFileTime([long]$set)).TotalDays } else { $null }
		$null = Add-Check 'krbtgt' 'krbtgt password' "$age days old" 'reset only if the README/a forensic question says the domain was compromised' ($age -gt 180) 'Report' 'never reset automatically; two resets invalidate every Kerberos ticket'
		continue
	}
	if ($uac -band 0x80000) {
		$null = Add-Check 'Unconstrained delegation' $name 'trusted for delegation to any service' 'not trusted for delegation' $true 'Report' 'dsa.msc > Properties > Delegation > "Do not trust this user for delegation"'
	}
	if (Get-Prop $u 'msDS-AllowedToDelegateTo') {
		$null = Add-Check 'Constrained delegation' $name "$(@($u.Properties['msds-allowedtodelegateto']) -join ', ')" 'only if the README needs it' $true 'Report'
	}
	if ($u.Properties['serviceprincipalname'].Count -gt 0) {
		$isPriv = $dn -in $privilegedUsers
		$null = Add-Check 'Service principal name' $name "$(@($u.Properties['serviceprincipalname']) -join ', ')" 'no SPN on user accounts (Kerberoastable)' $true 'Report' $(if ($isPriv) { 'PRIVILEGED account with an SPN - its password can be cracked offline' } else { 'remove the SPN unless a service needs it; otherwise give it a long password' })
	}
	if ($u.Properties['sidhistory'].Count -gt 0) {
		$null = Add-Check 'SID history' $name 'has sIDHistory' 'empty' $true 'Report' 'SID history can grant hidden privileges (e.g. an admin SID)'
	}
	if ((Get-Prop $u 'adminCount') -eq 1 -and $dn -notin $privilegedUsers -and $name -ne 'krbtgt') {
		$null = Add-Check 'adminCount' $name 'adminCount=1 but not in a privileged group' 'adminCount cleared' $true 'Report' 'a former admin, or a planted one - check its permissions and group history'
	}
	if ($uac -band 0x10000 -and $name -notin $self -and -not (& $isSystemAccount $u)) {
		$null = Add-Check 'Password never expires' $name 'password never expires' 'expires per policy' $true 'Report' 'uncheck in dsa.msc unless it is a service account'
	}
}

# Computers (other than DCs) trusted for unconstrained delegation.
foreach ($c in (Find-AD "(&(objectCategory=computer)$(Get-UacFilter 0x80000)(!(primaryGroupID=516))(!(primaryGroupID=521)))" 'sAMAccountName')) {
	$null = Add-Check 'Unconstrained delegation' (Get-Prop $c 'sAMAccountName') 'computer trusted for delegation to any service' 'constrained delegation or none' $true 'Report'
}
foreach ($c in (Find-AD '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' 'sAMAccountName')) {
	$null = Add-Check 'Resource-based delegation' (Get-Prop $c 'sAMAccountName') 'msDS-AllowedToActOnBehalfOfOtherIdentity set' 'empty unless needed' $true 'Report'
}

#
# Domain settings (ask-first).
#
$quota = $domainEntry.Properties['ms-DS-MachineAccountQuota'].Value
if (Add-Check 'Machine account quota' $domainDN $quota '0' ($null -ne $quota -and [int]$quota -gt 0) 'Fix' 'any user can join up to this many computers to the domain') {
	Invoke-ADFix "Set ms-DS-MachineAccountQuota to 0 (currently $quota) so ordinary users can't add computers to the domain" -Arguments $domainDN -Action {
		param($dn)
		$e = [ADSI]"LDAP://$dn"
		$e.Properties['ms-DS-MachineAccountQuota'].Value = 0
		$e.CommitChanges()
	}
}

# dSHeuristics 7th character = 2 allows anonymous LDAP operations. Only that
# character is changed; the others have their own meanings.
try {
	$dsDN = "CN=Directory Service,CN=Windows NT,CN=Services,$configDN"
	$heur = "$(([ADSI]"LDAP://$dsDN").Properties['dSHeuristics'].Value)"
	$anon = $heur.Length -ge 7 -and $heur[6] -ne '0'
	if (Add-Check 'Anonymous LDAP' 'dSHeuristics' $(if ($heur) { $heur } else { '(not set)' }) '7th character 0 (anonymous operations blocked)' $anon 'Fix') {
		Invoke-ADFix "Block anonymous LDAP operations (dSHeuristics '$heur' -> 7th character 0)" -Arguments $dsDN -Action {
			param($dn)
			$e = [ADSI]"LDAP://$dn"
			$chars = "$($e.Properties['dSHeuristics'].Value)".ToCharArray()
			$chars[6] = '0'
			$e.Properties['dSHeuristics'].Value = -join $chars
			$e.CommitChanges()
		}
	}
} catch { Write-Log -Level Warn "[AD] Could not read dSHeuristics: $($_.Exception.Message)" }


function Get-NspiHeuristics {
    param([string]$Value)
    $chars = $Value.PadRight(8, '0').ToCharArray()
    $chars[7] = '0'
    return -join $chars
}
function Select-UnsafeGpoAces {
    param($Aces, [string[]]$ProtectedSids, [switch]$Sysvol)
    foreach ($ace in $Aces) {
        if ($ace.Type -ne 'Allow' -or $ace.Sid -in $ProtectedSids) { continue }
        $rights = @(("$($ace.Rights)" -split ',').Trim())
        $unsafe = if ($Sysvol) {
            @($rights | Where-Object { $_ -in @('Write','WriteData','CreateFiles','AppendData','CreateDirectories','WriteAttributes','WriteExtendedAttributes','Modify','FullControl','Delete','DeleteSubdirectoriesAndFiles','ChangePermissions','TakeOwnership') }).Count -gt 0
        } else {
            (@($rights | Where-Object { $_ -in @('GenericAll','GenericWrite','WriteDacl','WriteOwner','CreateChild','DeleteChild','Delete','DeleteTree') }).Count -gt 0) -or
                ('WriteProperty' -in $rights -and (!$ace.ObjectType -or "$($ace.ObjectType)" -eq [guid]::Empty.ToString()))
        }
        if ($unsafe) { $ace }
    }
}
function Get-UnsafeGpoRules {
    param($Security, [string[]]$ProtectedSids, [switch]$Sysvol)
    $aces = @(foreach ($rule in $Security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        [pscustomobject]@{ Sid=$rule.IdentityReference.Value; Type="$($rule.AccessControlType)";
            Rights=$(if ($Sysvol) { "$($rule.FileSystemRights)" } else { "$($rule.ActiveDirectoryRights)" });
            ObjectType=$(if (!$Sysvol) { $rule.ObjectType }); Rule=$rule }
    })
    Select-UnsafeGpoAces -Aces $aces -ProtectedSids $ProtectedSids -Sysvol:$Sysvol
}
try {
    $dsDN = "CN=Directory Service,CN=Windows NT,CN=Services,$configDN"
    $heur = "$(([ADSI]"LDAP://$dsDN").Properties['dSHeuristics'].Value)"
    if (Add-Check 'Anonymous NSPI' 'dSHeuristics' $heur '8th character 0' ($heur.Length -ge 8 -and $heur[7] -ne '0') 'Fix') {
        Invoke-ADFix 'Block anonymous NSPI (set only dSHeuristics character 8 to 0)' -Arguments $dsDN -Action {
            param($dn)
            $e = [ADSI]"LDAP://$dn"
            $old = "$($e.Properties['dSHeuristics'].Value)"
            $new = Get-NspiHeuristics $old
            if ($new -eq $old) { return }
            New-Item -ItemType Directory -Path $outDir -Force -ErrorAction Stop | Out-Null
            @{ DN=$dn; dSHeuristics=$old } | ConvertTo-Json | Set-Content (Join-Path $outDir ("nspi-$([guid]::NewGuid()).json")) -ErrorAction Stop
            $e.Properties['dSHeuristics'].Value = $new
            $e.CommitChanges()
            $e.RefreshCache()
            if ("$($e.Properties['dSHeuristics'].Value)" -cne $new) { throw 'NSPI verification failed' }
        }
    }
} catch { Write-Log -Level Warn "[AD] NSPI check failed: $($_.Exception.Message)" }
try {
    $gpoDomainDN = "$(([ADSI]'LDAP://RootDSE').defaultNamingContext)"
    $gpoDomain = [ADSI]"LDAP://$gpoDomainDN"
    $gpoDomainSid = (New-Object Security.Principal.SecurityIdentifier($gpoDomain.Properties['objectSid'][0], 0)).Value
    $gpoProtected = @('S-1-5-18','S-1-5-32-544','S-1-3-0','S-1-5-9') + @(512,519,520,516 | ForEach-Object { "$gpoDomainSid-$_" })
    $policies = [ADSI]"LDAP://CN=Policies,CN=System,$gpoDomainDN"
    $gpoHits = @(foreach ($entry in $policies.Children) {
        if ($entry.SchemaClassName -ne 'groupPolicyContainer') { continue }
        $name = "$($entry.Properties['displayName'].Value)"
        try {
            $guid = "$($entry.Properties['cn'].Value)"
            if ($guid -notmatch '^\{[0-9a-fA-F-]{36}\}$') { throw 'Invalid GPO GUID' }
            $folder = Join-Path $env:SystemRoot "SYSVOL\domain\Policies\$guid"
            $adRules = @(Get-UnsafeGpoRules $entry.ObjectSecurity $gpoProtected)
            $fsRules = @()
            if ([IO.Directory]::Exists($folder)) {
                $fsRules = @(Get-UnsafeGpoRules ([IO.DirectoryInfo]::new($folder).GetAccessControl()) $gpoProtected -Sysvol)
            } else { Write-Log -Level Warn "GPO SYSVOL folder absent; skipping: $folder" }
            foreach ($rule in @($adRules) + @($fsRules)) {
                $null = Add-Check 'GPO edit permissions' $name "$($rule.Sid): $($rule.Rights)" 'Remove unauthorized write access' $true 'Fix'
            }
            if ($adRules.Count -or $fsRules.Count) {
                [pscustomobject]@{ Name=$name; Path=$entry.Path; Folder=$folder; Protected=$gpoProtected }
            }
        } catch { Write-Log -Level Warn "GPO inspection failed for ${name}: $($_.Exception.Message)" }
    })
    if ($gpoHits.Count) {
        Invoke-ADFix "Restrict GPO edit permissions: $(($gpoHits.Name | Select-Object -Unique) -join ', ')" -Arguments $gpoHits -Action {
            param($hits)
            $failures = @()
            foreach ($hit in $hits) {
                try {
                    $entry = [ADSI]$hit.Path
                    $security = $entry.ObjectSecurity
                    $adRules = @(Get-UnsafeGpoRules $security $hit.Protected)
                    $folderSecurity = $null
                    $fsRules = @()
                    if ([IO.Directory]::Exists($hit.Folder)) {
                        $directory = [IO.DirectoryInfo]::new($hit.Folder)
                        $folderSecurity = $directory.GetAccessControl()
                        $fsRules = @(Get-UnsafeGpoRules $folderSecurity $hit.Protected -Sysvol)
                    } else { Write-Log -Level Warn "GPO SYSVOL folder absent; skipping: $($hit.Folder)" }
                    if (!$adRules.Count -and !$fsRules.Count) { continue }
                    $dir = Join-Path (Get-StateRoot) 'ActiveDirectory'
                    New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
                    @{ Name=$hit.Name; Path=$hit.Path; Folder=$hit.Folder;
                        ADSddl=$security.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All);
                        FolderSddl=$(if ($folderSecurity) { $folderSecurity.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All) }) } |
                        ConvertTo-Json | Set-Content (Join-Path $dir ("gpo-$([guid]::NewGuid()).json")) -ErrorAction Stop
                    foreach ($ace in $adRules) { $security.RemoveAccessRuleSpecific($ace.Rule) }
                    if ($adRules.Count) { $entry.ObjectSecurity = $security; $entry.CommitChanges() }
                    foreach ($ace in $fsRules) {
                        $folderSecurity.RemoveAccessRuleSpecific($ace.Rule)
                        $replacement = [Security.AccessControl.FileSystemAccessRule]::new($ace.Rule.IdentityReference,
                            [Security.AccessControl.FileSystemRights]'ReadAndExecute, Synchronize',
                            $ace.Rule.InheritanceFlags, $ace.Rule.PropagationFlags, [Security.AccessControl.AccessControlType]::Allow)
                        $folderSecurity.AddAccessRule($replacement)
                    }
                    if ($fsRules.Count) { $directory.SetAccessControl($folderSecurity) }
                    $entry.RefreshCache()
                    if (@(Get-UnsafeGpoRules $entry.ObjectSecurity $hit.Protected).Count) { throw 'AD GPO ACL verification failed (possibly inherited write access)' }
                    if ($folderSecurity -and @(Get-UnsafeGpoRules ($directory.GetAccessControl()) $hit.Protected -Sysvol).Count) { throw 'SYSVOL GPO ACL verification failed (possibly inherited write access)' }
                } catch {
                    $failures += $hit.Name
                    Write-Log -Level Warn "GPO repair failed for $($hit.Name): $($_.Exception.Message)"
                }
            }
            if ($failures.Count) { throw "GPO repair/verification failed: $($failures -join ', ')" }
        }
    }
} catch { Write-Log -Level Warn "GPO ACL enumeration failed: $($_.Exception.Message)" }

# Pre-Windows 2000 Compatible Access: Anonymous Logon / Everyone in it let
# anonymous users read the whole directory.
try {
	$pre2k = [ADSI]'LDAP://<SID=S-1-5-32-554>'
	$pre2kDN = "$($pre2k.Properties['distinguishedName'].Value)"
	$badMembers = @(foreach ($m in @($pre2k.Properties['member'])) { if ("$m" -match '^CN=(S-1-5-7|S-1-1-0),') { "$m" } })
	foreach ($m in $badMembers) {
		$null = Add-Check 'Pre-Windows 2000 Compatible Access' (Resolve-Sid ($m -replace '^CN=([^,]+),.*$', '$1')) 'member' 'not a member (only Authenticated Users)' $true 'Fix'
	}
	if ($badMembers) {
		Invoke-ADFix "Remove Anonymous Logon/Everyone from 'Pre-Windows 2000 Compatible Access'" -Arguments @{ Group = $pre2kDN; Members = $badMembers } -Action {
			param($a)
			$e = [ADSI]"LDAP://$($a.Group)"
			foreach ($m in $a.Members) { $e.Properties['member'].Remove($m) }
			$e.CommitChanges()
		}
	} else { $null = Add-Check 'Pre-Windows 2000 Compatible Access' 'Anonymous Logon / Everyone' 'not members' 'not members' $false }
} catch { Write-Log -Level Warn "[AD] Could not read Pre-Windows 2000 Compatible Access: $($_.Exception.Message)" }

#
# Permissions on the domain root and AdminSDHolder (report-only). Flags
# replication rights (DCSync) and full/owner/DACL-write rights held by
# anyone other than the built-in admin and DC groups.
#
$trusted = @('S-1-5-18', 'S-1-5-9', 'S-1-5-32-544', "$domainSid-512", "$domainSid-516", "$domainSid-519", "$domainSid-498", "$domainSid-521")
$replicationRights = @{
	'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes'
	'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes All'
	'89e95b76-444d-4c62-991a-0facbeda640c' = 'Replicating Directory Changes In Filtered Set'
}
# SELF and CREATOR OWNER entries are part of every default ACL.
$trusted += 'S-1-5-10', 'S-1-3-0'
$R = [DirectoryServices.ActiveDirectoryRights]
foreach ($target in @(@{ Name = 'Domain root'; DN = $domainDN }, @{ Name = 'AdminSDHolder'; DN = "CN=AdminSDHolder,CN=System,$domainDN" })) {
	try {
		$acl = ([ADSI]"LDAP://$($target.DN)").ObjectSecurity
		$found = @{}
		foreach ($ace in $acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])) {
			$sid = $ace.IdentityReference.Value
			if ($ace.AccessControlType -ne 'Allow' -or $sid -in $trusted) { continue }
			# Composite rights (GenericAll/GenericWrite) count only when every
			# bit is present; plain read access is never flagged.
			$rights = $ace.ActiveDirectoryRights
			$allObjects = $ace.ObjectType -eq [Guid]::Empty
			$what = $null
			if (($rights -band $R::GenericAll) -eq $R::GenericAll) { $what = 'Full control' }
			elseif ($rights -band ($R::WriteDacl -bor $R::WriteOwner)) { $what = 'Change permissions/owner' }
			elseif (($rights -band $R::GenericWrite) -eq $R::GenericWrite -or (($rights -band $R::WriteProperty) -and $allObjects)) { $what = 'Write all properties' }
			elseif ($rights -band $R::ExtendedRight) {
				$guid = "$($ace.ObjectType)"
				if ($allObjects) { $what = 'All extended rights (includes DCSync)' }
				elseif ($replicationRights.ContainsKey($guid) -and $target.Name -eq 'Domain root') { $what = "$($replicationRights[$guid]) (DCSync)" }
			}
			if ($what) { $found["$sid"] = @(@($found["$sid"]) + $what | Where-Object { $_ }) }
		}
		foreach ($sid in $found.Keys) {
			$who = Resolve-Sid $sid
			$null = Add-Check "$($target.Name) permissions" $who ($found[$sid] -join '; ') 'only Administrators / Domain Admins / domain controllers' $true 'Report' `
				"remove with: dsacls ""$($target.DN)"" /R ""$who"" (removes every permission it has there) - or ADSI Edit > Security"
		}
		if ($found.Count -eq 0) { $null = Add-Check "$($target.Name) permissions" 'all entries' 'only built-in admin/DC groups' 'only built-in admin/DC groups' $false }
	} catch { Write-Log -Level Warn "[AD] Could not read the $($target.Name) permissions: $($_.Exception.Message)" }
}

#
# Report-only domain settings.
#
$ntds = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
$signing = $ntds.LDAPServerIntegrity
$null = Add-Check 'LDAP signing' 'LDAPServerIntegrity' $(if ($null -eq $signing) { '(default: none)' } else { $signing }) '2 (require signing)' ($signing -ne 2) 'Fix' `
	'Default Domain Controllers Policy > Security Options > "Domain controller: LDAP server signing requirements" = Require signing (older clients may fail to bind)'
if ($signing -ne 2) {
	Write-Log -Level Warn 'LDAP signing will also be written to the Default Domain Controllers Policy so a refresh keeps it.'
	Invoke-ADFix 'Require LDAP signing on this domain controller (LDAPServerIntegrity = 2; clients that use unsigned LDAP binds stop working)' -Action {
		$path = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
		Set-RegistryValue -Path $path -Name LDAPServerIntegrity -Type DWord -Value 2 -SnapshotDir $outDir | Out-Null
		if ((Get-ItemProperty -Path $path -ErrorAction Stop).LDAPServerIntegrity -ne 2) { throw 'LDAP signing verification failed.' }
		try {
			Set-GptTmplRegistryValue -GpoGuid '{6AC1786C-016F-11D2-945F-00C04FB984F9}' -Path 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity' -Type DWord -Value 2 -SnapshotDir $outDir -ErrorAction Stop
		} catch { Write-Log -Level Warn "LDAP signing is set locally, but the Default Domain Controllers Policy update failed; policy refresh may overwrite it: $_" }
	}
}
$binding = $ntds.LdapEnforceChannelBinding
$null = Add-Check 'LDAP channel binding' 'LdapEnforceChannelBinding' $(if ($null -eq $binding) { '(default: never)' } else { $binding }) '1 or 2' (-not $binding) 'Report' `
	'"Domain controller: LDAP server channel binding token requirements" = When supported'

try {
	$rb = [ADSI]"LDAP://CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$configDN"
	$enabled = $rb.Properties['msDS-EnabledFeatureBL'].Count -gt 0
	$null = Add-Check 'AD Recycle Bin' 'Recycle Bin feature' $(if ($enabled) { 'enabled' } else { 'disabled' }) 'enabled' (-not $enabled) 'Report' $(if ($enabled) {
			'deleted users/groups can be recovered - Get-ADObject -Filter * -IncludeDeletedObjects often answers forensic questions (e.g. a deleted user''s SID)'
		} else { 'enable in Active Directory Administrative Center if the README allows (cannot be turned off again)' })
} catch { }

# Fine-grained password policies can quietly weaken the domain policy for
# chosen users.
foreach ($pso in (Find-AD '(objectClass=msDS-PasswordSettings)' 'name', 'msDS-MinimumPasswordLength', 'msDS-PasswordComplexityEnabled', 'msDS-PSOAppliesTo', 'msDS-PasswordReversibleEncryptionEnabled' "CN=Password Settings Container,CN=System,$domainDN")) {
	$len = Get-Prop $pso 'msDS-MinimumPasswordLength'
	$weak = $len -lt 10 -or -not (Get-Prop $pso 'msDS-PasswordComplexityEnabled') -or (Get-Prop $pso 'msDS-PasswordReversibleEncryptionEnabled')
	$applies = @($pso.Properties['msds-psoappliesto'] | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', '
	$null = Add-Check 'Fine-grained password policy' (Get-Prop $pso 'name') "min length $len, complexity $(Get-Prop $pso 'msDS-PasswordComplexityEnabled'); applies to: $applies" 'at least as strict as the domain policy' $weak 'Report'
}

# Group Policy objects other than the two defaults: planted GPOs can push
# insecure settings back at every refresh.
$defaultGpos = '{31B2F340-016D-11D2-945F-00C04FB984F9}', '{6AC1786C-016F-11D2-945F-00C04FB984F9}'
foreach ($gpo in (Find-AD '(objectClass=groupPolicyContainer)' 'name', 'displayName', 'whenChanged' "CN=Policies,CN=System,$domainDN")) {
	if ((Get-Prop $gpo 'name') -in $defaultGpos) { continue }
	$null = Add-Check 'Group Policy' (Get-Prop $gpo 'displayName') "custom GPO, changed $(Get-Prop $gpo 'whenChanged')" 'review its settings' $true 'Report' 'gpmc.msc > Settings tab - look for disabled Defender/firewall, weak password policy, startup scripts'
}

if ($rows.Count -gt 0) {
	New-Item -ItemType Directory -Path $outDir -Force -WhatIf:$false | Out-Null
	$rows | Export-Csv -Path (Join-Path $outDir 'ad-review.csv') -NoTypeInformation -WhatIf:$false
	$bad = @($rows | Where-Object Status -eq 'Insecure').Count
	Write-Log -Level Info "Active Directory: $($rows.Count) check(s), $bad need attention - $outDir\ad-review.csv."
}
Write-Log -Level Info 'Active Directory: done.'
