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
