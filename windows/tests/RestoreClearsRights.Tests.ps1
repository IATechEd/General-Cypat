# Mock test: Restore must clear user rights granted after the snapshot (rights
# absent from the snapshot export). Compatible with Windows PowerShell 5.1 and Linux pwsh.
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../lib/State.psm1'), [ref]$null, [ref]$null)
$fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-ClearedRightsInf' }, $true)
. ([scriptblock]::Create($fn.Extent.Text))
function Write-Log { param($Level, $Message) }
function Assert-True { param($Condition, $Message) if (-not $Condition) { throw $Message } }
$work = Join-Path ([IO.Path]::GetTempPath()) ('rcr-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
	$snap = Join-Path $work 'snap.inf'
	Set-Content -LiteralPath $snap -Value @('[Unicode]', 'Unicode=yes', '[System Access]', 'MaximumPasswordAge = 42', '[Privilege Rights]', 'SeTcbPrivilege = Jude', 'SeInteractiveLogonRight = *S-1-5-32-544', '[Version]', 'Revision=1')
	$script:currentRights = @('SeTcbPrivilege = ', 'SeInteractiveLogonRight = *S-1-5-32-544', 'SeDenyBatchLogonRight = *S-1-5-32-546', 'SeMachineAccountPrivilege = *S-1-5-32-544')
	function secedit {
		$cfg = $args[([array]::IndexOf($args, '/cfg') + 1)]
		Set-Content -LiteralPath $cfg -Value (@('[Unicode]', '[Privilege Rights]') + $script:currentRights)
		$global:LASTEXITCODE = 0
	}
	$global:LASTEXITCODE = 0
	$result = New-ClearedRightsInf -SnapshotInf $snap -WorkDir $work
	$text = (Get-Content -LiteralPath $result) -join "`n"
	Assert-True ($result -ne $snap) 'An augmented inf must be produced when rights were added.'
	Assert-True ($text -match '(?m)^SeDenyBatchLogonRight = *$') 'Added deny right must be cleared.'
	Assert-True ($text -match '(?m)^SeMachineAccountPrivilege = *$') 'Added privilege must be cleared.'
	Assert-True ($text -match '(?m)^SeTcbPrivilege = Jude') 'Snapshot rights must be preserved.'
	Assert-True ($text -match 'MaximumPasswordAge = 42') 'Other snapshot sections must be preserved.'
	Assert-True ($text.IndexOf('SeDenyBatchLogonRight') -gt $text.IndexOf('[Privilege Rights]') -and $text.IndexOf('SeDenyBatchLogonRight') -lt $text.IndexOf('[Version]')) 'Clears must sit inside the Privilege Rights section.'
	# Nothing extra: the snapshot file is used unchanged.
	$script:currentRights = @('SeTcbPrivilege = ', 'SeInteractiveLogonRight = *S-1-5-32-544')
	Assert-True ((New-ClearedRightsInf -SnapshotInf $snap -WorkDir $work) -eq $snap) 'No extra rights must leave the snapshot untouched.'
	# Export failure: warn and fall back to the snapshot.
	function secedit { $global:LASTEXITCODE = 1 }
	Assert-True ((New-ClearedRightsInf -SnapshotInf $snap -WorkDir $work) -eq $snap) 'Export failure must fall back to the snapshot.'
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'Restore clears added rights: mocked checks passed.'
