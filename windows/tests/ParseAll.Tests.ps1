# Every script and module must parse. Mock tests of helper functions can pass while a
# script itself is syntactically broken, so check them all directly.
$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..'
$failures = @()
$files = @(Get-ChildItem -Path $root -Recurse -File -Include *.ps1, *.psm1, *.psd1 |
		Where-Object { $_.FullName -notmatch '[\\/](state|VMImage|feed|\.git)[\\/]' })
foreach ($file in $files) {
	$tokens = $null; $errors = $null
	[void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
	foreach ($e in @($errors)) { $failures += "$($file.FullName.Substring($root.Length)):$($e.Extent.StartLineNumber): $($e.Message)" }
}
if ($failures.Count -gt 0) { throw "Parse errors:`n$($failures -join "`n")" }
Write-Host "All $($files.Count) scripts and modules parse."
