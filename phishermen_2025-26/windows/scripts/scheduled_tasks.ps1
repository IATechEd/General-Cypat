<#
CyberPatriot-Safe Scheduled Task Hardening
DISABLES suspicious USER persistence tasks only.
#>

[CmdletBinding()]
param(
    [string[]]$AllowedTasks = @()
)

Write-Host "=== Scheduled Tasks Hardening (CyPat Safe Mode) ===" -ForegroundColor Cyan

function Is-UserPersistencePath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }

    $p = $Path.ToLower()

    $userRoots = @(
        "\appdata\",
        "\temp\",
        "\downloads\",
        "\desktop\"
    )

    foreach ($r in $userRoots) {
        if ($p -like "*$r*") { return $true }
    }

    if ($p -match '\.(bat|cmd|ps1|vbs|js)$') { return $true }

    return $false
}

function Is-SuspiciousTaskName {
    param([string]$Name)

    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }

    $n = $Name.ToLower()

    if (
        $n -match 'update_\d+' -or
        $n -match 'svc\d+' -or
        $n -match '.*\d{4,}$' -or
        $n -match 'chrome.*update.*\d' -or
        $n -match 'random'
    ) {
        return $true
    }

    return $false
}

$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue

foreach ($task in $tasks) {

    $name   = $task.TaskName
    $uri    = $task.TaskPath + $task.TaskName
    $author = ($task.Author + "").ToLower()
    $actions = $task.Actions

    if ($AllowedTasks -contains $name) { continue }

    # Always keep Windows and Microsoft namespaces
    if ($task.TaskPath -like "\Microsoft\*") { continue }
    if ($task.TaskPath -like "\Windows\*") { continue }

    # SYSTEM tasks are not touched
    if ($task.Principal.UserId -match "SYSTEM") { continue }

    $userPathHit = $false
    foreach ($a in $actions) {
        if ($a.Execute -and (Is-UserPersistencePath $a.Execute)) {
            $userPathHit = $true
        }
        if ($a.Arguments -and (Is-UserPersistencePath $a.Arguments)) {
            $userPathHit = $true
        }
    }

    $badName = Is-SuspiciousTaskName $name

    if ($userPathHit -or $badName) {
        Write-Host "  [!] Disabling suspicious task: $uri" -ForegroundColor Yellow
        Disable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName | Out-Null
    }
}

Write-Host "`n=== Scheduled Task Hardening Complete (Safe) ===" -ForegroundColor Green
