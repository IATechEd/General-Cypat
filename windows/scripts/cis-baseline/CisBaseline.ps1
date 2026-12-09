[CmdletBinding(SupportsShouldProcess)]
param()

#
# Extra registry baseline from cnf/cis-items.psd1 (CIS Windows 11 / Server 2022
# benchmarks, used as a reference). Nothing here is README-driven and nothing
# is applied without your answer:
#   - 'safe' items: one prompt per Area, listing exactly what would change
#   - 'ask' items: one prompt each, with what it can break
# Items already compliant are skipped; a stricter existing value is kept.
# Unattended runs answer no to every prompt, so they change nothing.
#
Write-Log -Level Info 'CIS baseline: checking extra registry settings.'
$items = @(Get-CisItems)
$platform = Get-CisPlatform
$required = @(@($Scenario.CriticalServices) + @($Scenario.ProtectedServices) | Where-Object { $_ })
$status = @(Get-CisItemStatus -Items $items -Platform $platform -RequiredServices $required)
$todo = @($status | Where-Object { -not $_.Compliant })
Write-Log -Level Info "CIS baseline ($platform): $($status.Count) applicable, $($status.Count - $todo.Count) already compliant, $($todo.Count) to review."
$snapshot = Backup-CategoryState -Category CisBaseline
$applied = 0

function Format-CisCurrent { param($Current) if ($null -eq $Current) { 'not set' } else { "$Current" } }
function Write-CisItem {
	param($Row)
	$value = $Row.Item.Value
	# Bit-mask settings keep whatever extra bits are already set.
	if ($Row.Item.Op -eq 'bits' -and $null -ne $Row.Current) { $value = [int]([long]$Row.Current -bor [long]$Row.Item.Value) }
	Set-RegistryValue -Path $Row.Item.Path -Name $Row.Item.Item -Type $Row.Item.Type -Value $value -SnapshotDir $snapshot
}

# One prompt per Area for the safe items.
foreach ($area in @($todo | Where-Object { $_.Item.Group -eq 'safe' } | Group-Object { $_.Item.Area })) {
	$rows = @($area.Group)
	Write-Host "`n[$($area.Name)]"
	foreach ($r in $rows) {
		Write-Host ("  {0}  [{1}]  now: {2}  ->  {3} {4}" -f $r.Item.Name, $r.Item.Ref, (Format-CisCurrent $r.Current), $r.Item.Op, $r.Item.Value)
	}
	if (Test-DryRun) { continue }
	if (Confirm-Action "Apply these $($rows.Count) '$($area.Name)' settings") {
		foreach ($r in $rows) { Write-CisItem $r; $applied++ }
	}
}

# Items with a downside get their own prompt.
foreach ($r in @($todo | Where-Object { $_.Item.Group -eq 'ask' })) {
	Write-Host ("`n{0}  [{1}]  now: {2}  ->  {3} {4}" -f $r.Item.Name, $r.Item.Ref, (Format-CisCurrent $r.Current), $r.Item.Op, $r.Item.Value)
	if (Test-DryRun) { continue }
	if (Confirm-Action "Apply '$($r.Item.Name)' ($($r.Item.Warn))") { Write-CisItem $r; $applied++ }
}

# Logon banner (CIS 2.3.7.4 / 2.3.7.5): the wording is yours, so ask for it. A blank answer skips.
$sysKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$hasBanner = -not [string]::IsNullOrWhiteSpace((Read-CisRegistryValue -Path $sysKey -Name 'LegalNoticeText'))
# A banner needs an acknowledgement at sign-in, which would interrupt a configured automatic logon.
$autoLogon = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name AutoAdminLogon -ErrorAction SilentlyContinue).AutoAdminLogon -eq '1'
if ($autoLogon -and -not $hasBanner) { Write-Log -Level Warn 'Skipped logon banner: automatic logon is configured and the banner would interrupt it.' }
if (-not $hasBanner -and -not $autoLogon -and -not (Test-DryRun) -and -not (Test-Unattended) -and
	(Confirm-Action 'Set a logon warning banner (you type the title and text; shown before every sign-in)')) {
	$title = Read-Host 'Banner title (blank = skip)'
	$text = if (-not [string]::IsNullOrWhiteSpace($title)) { Read-Host 'Banner text' }
	if (-not [string]::IsNullOrWhiteSpace($title) -and -not [string]::IsNullOrWhiteSpace($text)) {
		Set-RegistryValue -Path $sysKey -Name 'LegalNoticeCaption' -Type String -Value $title -SnapshotDir $snapshot
		Set-RegistryValue -Path $sysKey -Name 'LegalNoticeText' -Type String -Value $text -SnapshotDir $snapshot
		$applied++
	}
}

Write-Log -Level Info "CIS baseline: done ($applied setting(s) applied; undo with Restore-CategoryState -Category CisBaseline)."
