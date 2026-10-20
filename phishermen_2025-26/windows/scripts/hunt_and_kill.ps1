# -------------------------------------------------------------------------------------
# DEFINITIONS
# -------------------------------------------------------------------------------------

$SuspiciousPaths = @(
    "$env:USERPROFILE\AppData",
    "C:\Users\Public",
    "C:\ProgramData",
    "C:\Temp",
    "C:\Windows\Temp",
    "Recycle",    # yes malware hides here
    "Desktop",    # malware dropped manually
    "Downloads"
)

$GoodSvchost = "C:\Windows\System32\svchost.exe"

$SuspiciousPorts = @(22, 23, 1337, 3389, 6666, 8081, 4444, 9001, 9002, 10101, 12345)

Write-Host "`n[*] Scanning running processes for suspicious paths..." -ForegroundColor Cyan

$procs = Get-Process -IncludeUserName -ErrorAction SilentlyContinue | ForEach-Object {
    try {
        $_ | Select-Object Name,Id,Path,UserName
    } catch {
        $_ | Select-Object Name,Id,@{n='Path';e={$null}},UserName
    }
}

$badProcs = @()

foreach ($p in $procs) {

    # Never touch kernel / system pseudo-processes
    if ($p.Id -le 4) { continue }

    # If path is missing, but not kernel → suspicious
    if (-not $p.Path) {
        $badProcs += $p
        continue
    }

    # Skip Microsoft-signed binaries
    try {
        $sig = Get-AuthenticodeSignature $p.Path
        if ($sig.SignerCertificate -and
            $sig.SignerCertificate.Subject -like "*Microsoft*") {
            continue
        }
    } catch {}

    # Suspicious directories
    foreach ($sp in $SuspiciousPaths) {
        if ($p.Path -like "$sp*") {
            $badProcs += $p
            break
        }
    }

    # svchost must ONLY run from System32
    if ($p.Name -ieq "svchost" -and $p.Path -ne $GoodSvchost) {
        $badProcs += $p
    }
}

$badProcs = $badProcs | Sort-Object Id -Unique

if ($badProcs.Count -gt 0) {
    Write-Host "`n[!] Suspicious processes detected:" -ForegroundColor Red
    $badProcs | Format-Table -AutoSize
} else {
    Write-Host "[+] No obviously suspicious process paths detected."
}

foreach ($proc in $badProcs) {
    $name = $proc.Name
    $path = $proc.Path

    Write-Host "`n[!] ACTION REQUIRED: Suspicious process: $name ($path)" -ForegroundColor Yellow
    $yn = Read-Host "Kill process and delete file? (Y/N)"

    if ($yn -match "^[Yy]") {
        try {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        } catch {}
        if (Test-Path $path) { Remove-Item $path -Force -ErrorAction SilentlyContinue }
        Write-Host "  [+] Removed $name"
    }
}

Write-Host "`n[*] Scanning autoruns locations..." -ForegroundColor Cyan

$StartupPaths = @(
    "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

$RegistryRunKeys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)

# Startup folder cleanup
foreach ($p in $StartupPaths) {
    $files = Get-ChildItem $p -Recurse -ErrorAction SilentlyContinue

    foreach ($f in $files) {
        if ($f.Name -ne "desktop.ini") {
            Write-Host "[!] Suspicious startup item: $($f.FullName)" -ForegroundColor Yellow
            $yn = Read-Host "Delete it? (Y/N)"
            if ($yn -match "^[Yy]") { Remove-Item $f.FullName -Force }
        }
    }
}

# Registry run keys
foreach ($rk in $RegistryRunKeys) {
    try {
        $items = Get-ItemProperty $rk -ErrorAction SilentlyContinue

        if ($items) {
            foreach ($name in $items.PSObject.Properties.Name) {
                if ($name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }

                $value = $items.$name

                # Suspicious locations
                $susp = $false
                foreach ($sp in $SuspiciousPaths) {
                    if ($value -like "$sp*") { $susp = $true }
                }

                if ($susp) {
                    Write-Host "[!] Suspicious registry autorun ($rk): $name = $value" -ForegroundColor Yellow
                    $yn = Read-Host "Delete this autorun entry? (Y/N)"
                    if ($yn -match "^[Yy]") { Remove-ItemProperty -Path $rk -Name $name -Force }
                }
            }
        }
    } catch {}
}

Write-Host "`n[*] Searching for unsigned executables (sigcheck equivalent)..." -ForegroundColor Cyan

$exeFiles = Get-ChildItem -Path C:\ -Recurse -Include *.exe -ErrorAction SilentlyContinue

$unsigned = @()

foreach ($f in $exeFiles) {
    try {
        $sig = Get-AuthenticodeSignature $f.FullName

        if ($sig.Status -ne "Valid") {
            # Filter out pure Windows system directories
            if ($f.FullName -notlike "C:\Windows\System32\*" -and
                $f.FullName -notlike "C:\Windows\SysWOW64\*") {
                
                $unsigned += [pscustomobject]@{
                    File = $f.FullName
                    Signature = $sig.Status
                }
            }
        }
    } catch {}
}

if ($unsigned.Count -gt 0) {
    Write-Host "[!] Unsigned executables detected:" -ForegroundColor Red
    $unsigned | Format-Table -AutoSize
} else {
    Write-Host "[+] No unsigned executables found (outside system folders)."
}

Write-Host "`n[*] Checking network listeners..." -ForegroundColor Cyan

$netstat = netstat -ano | Select-String LISTENING

$suspNet = @()

foreach ($line in $netstat) {
    if ($line -match "(\d+\.\d+\.\d+\.\d+):(\d+)\s") {
        $port = [int]$matches[2]
        if ($SuspiciousPorts -contains $port) {
            $pid = ($line -split "\s+")[-1]
            $suspNet += [pscustomobject]@{
                Port = $port
                PID  = $pid
            }
        }
    }
}

if ($suspNet.Count -gt 0) {
    Write-Host "[!] Suspicious listeners found:" -ForegroundColor Red
    $suspNet | Format-Table -AutoSize

    foreach ($entry in $suspNet) {
        $p = Get-Process -Id $entry.PID -ErrorAction SilentlyContinue

        if ($p) {
            Write-Host "`n[!] Suspicious process on port $($entry.Port): $($p.Name) ($($p.Id))"
            $yn = Read-Host "Kill & delete executable? (Y/N)"

            if ($yn -match "^[Yy]") {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                if ($p.Path) { Remove-Item $p.Path -Force -ErrorAction SilentlyContinue }
            }
        }
    }
} else {
    Write-Host "[+] No suspicious listeners active."
}

Write-Host "`n=== Hunt Complete ===" -ForegroundColor Green
