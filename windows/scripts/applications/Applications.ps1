[CmdletBinding(SupportsShouldProcess)]
param()

Write-Log -Level Info 'Applications: checking prohibited software and app security settings.'
$appDir = Join-Path (Get-StateRoot) 'Applications'
$readmeText = Get-ScenarioReadmeText -NoOpen

#
# Tier 2: prohibited software (hacking tools, remote access, P2P, games)
# that the README doesn't name. Only programs with a silent uninstaller are
# offered; the rest are listed for removal by hand. Asked per program.
#
foreach ($app in (Get-SuspectSoftware)) {
	$firstWord = ($app.DisplayName -split '\s+')[0]
	if ($readmeText -and $readmeText -match [regex]::Escape($firstWord)) {
		Write-Log -Level Info "Kept '$($app.DisplayName)': the README mentions '$firstWord'."
		continue
	}
	if (-not $app.QuietUninstallString) {
		Write-Log -Level Warn "Prohibited-looking software '$($app.DisplayName)' has no silent uninstaller - remove by hand if unauthorized: $($app.UninstallString)"
		continue
	}
	if ((Confirm-Action "Uninstall '$($app.DisplayName)' ($($app.Publisher)) - not mentioned in the README") -and
		$PSCmdlet.ShouldProcess($app.DisplayName, 'Uninstall')) {
		$proc = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', $app.QuietUninstallString -PassThru -WindowStyle Hidden
		if ($proc.WaitForExit(300000)) { Write-Log -Level Warn "Uninstalled '$($app.DisplayName)' (exit $($proc.ExitCode))." }
		else { Write-Log -Level Warn "Uninstall of '$($app.DisplayName)' still running after 5 min - check it by hand." }
	}
}

#
# Tier 2: FileZilla Client minimum TLS version (0=1.0 ... 3=1.3). Scored on
# images that ship FileZilla; 1.3 can't talk to very old FTPS servers,
# hence asked. The original filezilla.xml is backed up first.
#
$fzConfigs = @(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
		Get-Item -LiteralPath (Join-Path $_.FullName 'AppData\Roaming\FileZilla\filezilla.xml') -ErrorAction SilentlyContinue
	} | Where-Object { (Select-String -LiteralPath $_.FullName -Pattern '<Setting name="Minimum TLS Version">[0-2]</Setting>' -Quiet) })
if ($fzConfigs -and (Confirm-Action "Set FileZilla minimum TLS version to 1.3 for: $(($fzConfigs | ForEach-Object { $_.Directory.Parent.Parent.Parent.Name }) -join ', ')")) {
	if (Get-Process -Name filezilla -ErrorAction SilentlyContinue) {
		Write-Log -Level Warn 'FileZilla is running - it rewrites its settings on exit; close it and re-run this category if the change is lost.'
	}
	foreach ($cfg in $fzConfigs) {
		if (-not $PSCmdlet.ShouldProcess($cfg.FullName, 'Minimum TLS 1.3')) { continue }
		New-Item -ItemType Directory -Path $appDir -Force | Out-Null
		Copy-Item -LiteralPath $cfg.FullName -Destination (Join-Path $appDir "filezilla-$($cfg.Directory.Parent.Parent.Parent.Name).xml") -Force
		$text = [IO.File]::ReadAllText($cfg.FullName)
		$text = $text -replace '<Setting name="Minimum TLS Version">[0-2]</Setting>', '<Setting name="Minimum TLS Version">3</Setting>'
		[IO.File]::WriteAllText($cfg.FullName, $text, [Text.UTF8Encoding]::new($false))
		Write-Log -Level Info "FileZilla minimum TLS set to 1.3 in $($cfg.FullName)."
	}
}

Write-Log -Level Info 'Applications: done.'
