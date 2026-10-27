$script:LogFile = $null
$script:Unattended = $false
$script:DryRun = $false

function Set-LogFile {
	param([Parameter(Mandatory)][string]$Path)
	$dir = Split-Path -Parent $Path
	if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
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
	if ($script:LogFile) { Add-Content -Path $script:LogFile -Value $line }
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
function Enable-RequiredService {
	param([Parameter(Mandatory)][string[]]$Name)
	foreach ($n in $Name) {
		$svc = Get-Service -Name $n -ErrorAction SilentlyContinue
		if ($null -eq $svc -or ($svc.StartType -ne 'Disabled' -and $svc.Status -eq 'Running')) { continue }
		if ($script:DryRun) { Write-Host "What if: Ensure service $n is Automatic and running"; continue }
		try {
			if ($svc.StartType -eq 'Disabled') {
				Set-Service -Name $n -StartupType Automatic -ErrorAction Stop
				Write-Log -Level Info "Required service $n was Disabled - set to Automatic."
			}
			Start-Service -Name $n -ErrorAction Stop
			Write-Log -Level Info "Started required service $n."
		} catch {
			Write-Log -Level Warn "Required service $n could not be enabled/started: $($_.Exception.Message)"
		}
	}
}

# Stops a service without hanging the run: a service with a broken or
# hostile component can stay in STOP_PENDING forever (Stop-Service then
# blocks). Waits up to $Seconds; with -KillIfStuck, ends the service's
# process - only when it runs in its own process (never a shared svchost).
# Returns $true when the service ended up stopped.
function Stop-ServiceBounded {
	param([Parameter(Mandatory)][string]$Name, [int]$Seconds = 30, [switch]$KillIfStuck)
	$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
	if (-not $svc -or $svc.Status -eq 'Stopped') { return $true }
	sc.exe stop $Name | Out-Null
	for ($i = 0; $i -lt [math]::Ceiling($Seconds / 2) -and (Get-Service -Name $Name).Status -ne 'Stopped'; $i++) { Start-Sleep -Seconds 2 }
	if ((Get-Service -Name $Name).Status -eq 'Stopped') { return $true }
	$cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
	if ($KillIfStuck -and $cim.ProcessId -and $cim.PathName -notmatch '(?i)svchost\.exe') {
		Stop-Process -Id $cim.ProcessId -Force -ErrorAction SilentlyContinue
		Write-Log -Level Warn "$Name did not stop within ${Seconds}s - ended its process (PID $($cim.ProcessId))."
		Start-Sleep -Seconds 3
		return (Get-Service -Name $Name).Status -eq 'Stopped'
	}
	Write-Log -Level Warn "$Name did not stop within ${Seconds}s (still $((Get-Service -Name $Name).Status)) - it will be fully stopped after a reboot."
	return $false
}

# 16 random characters with every class present (satisfies complexity and
# the 14-character minimum).
function New-RandomPassword {
	$sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%*-_=+?'
	$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
	$pick = { param($chars) $b = New-Object byte[] 1; $rng.GetBytes($b); $chars[$b[0] % $chars.Length] }
	$chars = @(foreach ($set in $sets) { & $pick $set }) + @(foreach ($i in 1..12) { & $pick ($sets -join '') })
	return -join ($chars | Sort-Object { Get-Random })
}

# Installed programs commonly prohibited on images (hacking, remote access,
# P2P, games). Matched on name or publisher (Npcap is "Nmap Project").
function Get-SuspectSoftware {
	$pattern = 'nmap|zenmap|wireshark|npcap|netcat|ncat|hashcat|john the ripper|cain|ophcrack|metasploit|burp|' +
		'angry ip|advanced ip scanner|teamviewer|anydesk|ultraviewer|vnc|ammyy|utorrent|bittorrent|qbittorrent|' +
		'vuze|frostwire|limewire|tor browser|ccleaner|driver ?easy|360|cheat engine|minecraft|steam'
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

Export-ModuleMember -Function Write-Log, Set-LogFile, Set-Unattended, Set-DryRun, Test-DryRun, Confirm-Action, Enable-RequiredService, Stop-ServiceBounded, New-RandomPassword, Get-SuspectSoftware, Test-IsAdministrator
