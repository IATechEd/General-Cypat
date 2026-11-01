[CmdletBinding(SupportsShouldProcess)]
param()

$eventLogReady = Enable-RequiredService -Name EventLog -PassThru
if (-not (Test-DryRun) -and ($eventLogReady -eq $false -or (Get-Service -Name EventLog -ErrorAction Stop).Status -ne 'Running')) {
	throw 'EventLog is not running; audit settings were left unchanged. Required-service repair may have been declined or unavailable; review the preceding warnings and service permissions/start configuration, then retry.'
}
Write-Log -Level Info 'Audit Policy: capturing rollback snapshot.'
$snapshot = Backup-CategoryState -Category AuditPolicy

# Keep a copy of the Security log as it was: full auditing can roll it over
# fast, and forensic questions often depend on events planted in it.
if (-not (Test-DryRun)) {
	$tmp = Join-Path $env:TEMP "Security-$PID.evtx"
	& { $ErrorActionPreference = 'Continue'; wevtutil epl Security $tmp 2>$null }
	if ($LASTEXITCODE -eq 0 -and (Test-Path $tmp)) {
		Move-Item -Path $tmp -Destination (Join-Path $snapshot 'Security-before.evtx') -Force
		Write-Log -Level Info 'Saved a copy of the Security event log before changing auditing.'
	} else {
		throw "Could not preserve the Security event log (wevtutil exit $LASTEXITCODE); audit settings were left unchanged."
	}
}

# Every subcategory gets success and failure. Scoring engines commonly read
# the legacy categories from a secedit export ("Audit Logon Events",
# "Audit Privilege Use", ...), and those only report Success+Failure once
# *every* subcategory in the category is set - a partial list (the old
# 27-item one) left Logon/Logoff and Privilege Use reading as "No auditing".
# Extra auditing is always safe and reversible; the snapshot above restores it.
if ($PSCmdlet.ShouldProcess('All audit categories', 'Enable success and failure auditing')) {
	auditpol /set /category:* /success:enable /failure:enable | Out-Null
	if ($LASTEXITCODE -ne 0) { Write-Log -Level Warn "auditpol /set exited $LASTEXITCODE." }
	else { Write-Log -Level Info 'All audit categories set to Success and Failure.' }
	# Keep them across policy refreshes: a local GPO audit.csv would otherwise reset them.
	try {
		if (Sync-AuditPolicyFile -SnapshotDir $snapshot) { Write-Log -Level Info 'Local Group Policy audit file updated, so a policy refresh keeps these audit settings.' }
	} catch { Write-Log -Level Warn "Could not keep audit settings across policy refreshes (local GPO audit file): $($_.Exception.Message)" }
}

# More auditing fills the Security log faster; give it room (default 20 MB).
if ($PSCmdlet.ShouldProcess('Security event log', 'Set max size to 192 MB')) {
	wevtutil sl Security /ms:201326592 | Out-Null
	if ($LASTEXITCODE -ne 0) { Write-Log -Level Warn "Could not resize the Security log (wevtutil exit $LASTEXITCODE)." }
}

Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -Type DWord -Value 1

Write-Log -Level Info 'Audit Policy: done.'

function Test-UnsafeEvtxAce {
    param([string]$Sid, [string]$AccessType, [long]$Rights)
    # Individual mutation bits only: composite FullControl includes harmless read bits.
    $writeMask = 2 -bor 4 -bor 16 -bor 256 -bor 65536 -bor 262144 -bor 524288
    return ($AccessType -eq 'Allow' -and $Sid -in @('S-1-1-0','S-1-5-32-545','S-1-5-11','S-1-5-4') -and ($Rights -band $writeMask) -ne 0)
}
function Get-UnsafeEvtxRules {
    param($Acl)
    @($Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        Test-UnsafeEvtxAce $_.IdentityReference.Value "$($_.AccessControlType)" ([long]$_.FileSystemRights)
    })
}
$evtxFiles = @()
try {
$evtxFiles = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32\winevt\Logs') -Filter '*.evtx' -File -ErrorAction Stop | ForEach-Object {
    try { if (@(Get-UnsafeEvtxRules $_.GetAccessControl()).Count) { $_.FullName } }
    catch { Write-Log -Level Warn "Cannot inspect event log ACL $($_.Exception.Message)" }
})
} catch { Write-Log -Level Warn "Event log file ACL enumeration failed; review required: $($_.Exception.Message)" }
if ($evtxFiles.Count) {
    $question = "Remove broad-principal write ACEs from event logs: $($evtxFiles -join ', ')"
    if (Test-DryRun) { Write-Host "What if: $question" }
    elseif (-not (Test-Unattended) -and (Confirm-Action $question) -and $PSCmdlet.ShouldProcess('Event log file ACLs', $question) -and -not (Test-DryRun)) {
        foreach ($file in $evtxFiles) {
            try {
                $info = [IO.FileInfo]::new($file)
                $acl = $info.GetAccessControl()
                $bad = @(Get-UnsafeEvtxRules $acl)
                if (-not $bad.Count) { continue }
                if (@($bad | Where-Object { $_.IsInherited }).Count) { throw 'Unsafe inherited ACE requires parent ACL review; file left unchanged' }
                @{ File=$file; SDDL=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All) } |
                    ConvertTo-Json | Set-Content (Join-Path $snapshot ("evtx-acl-$([guid]::NewGuid()).json")) -ErrorAction Stop
                foreach ($ace in $bad) { $acl.RemoveAccessRuleSpecific($ace) }
                $info.SetAccessControl($acl)
                if (@(Get-UnsafeEvtxRules $info.GetAccessControl()).Count) { throw 'Event log ACL verification failed' }
            } catch { Write-Log -Level Warn "Event log ACL repair failed for ${file}: $($_.Exception.Message)" }
        }
    }
}
