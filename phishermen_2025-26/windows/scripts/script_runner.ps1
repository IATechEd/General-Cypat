# Master Script Runner
# Runs all PowerShell scripts in succession with error logging

$ErrorActionPreference = "Continue"
$scriptPath = "C:\Users\Frieren\Downloads\windows\scripts"
$errorLogPath = Join-Path $scriptPath "script_errors.log"
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

# Clear previous error log
if (Test-Path $errorLogPath) {
    Remove-Item $errorLogPath -Force
}

# Initialize error log
"Script Execution Log - Started at $timestamp" | Out-File $errorLogPath -Encoding UTF8
"=" * 80 | Out-File $errorLogPath -Append

# Get all PowerShell scripts in directory (excluding this runner script)
$currentScript = $MyInvocation.MyCommand.Name
$scripts = Get-ChildItem -Path $scriptPath -Filter "*.ps1" | 
    Where-Object { $_.Name -ne $currentScript } |
    Sort-Object Name |
    Select-Object -ExpandProperty Name

$successCount = 0
$errorCount = 0

foreach ($script in $scripts) {
    $scriptFullPath = Join-Path $scriptPath $script
    
    Write-Host ""
    Write-Host ("=" * 80) -ForegroundColor Cyan
    Write-Host "EXECUTING: $script" -ForegroundColor Yellow
    Write-Host ("=" * 80) -ForegroundColor Cyan
    Write-Host ""
    
    if (-not (Test-Path $scriptFullPath)) {
        $msg = "ERROR: Script not found - $script"
        Write-Host $msg -ForegroundColor Red
        "" | Out-File $errorLogPath -Append
        $msg | Out-File $errorLogPath -Append
        $errorCount++
        continue
    }
    
    try {
        $startTime = Get-Date
        & powershell.exe -ExecutionPolicy Bypass -NoProfile -File "$scriptFullPath"
        $endTime = Get-Date
        $duration = ($endTime - $startTime).TotalSeconds
        
        if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) {
            throw "Script exited with code: $LASTEXITCODE"
        }
        
        $completionMsg = "[COMPLETED: $script in " + [math]::Round($duration, 2) + "s]"
        Write-Host ""
        Write-Host $completionMsg -ForegroundColor Green
        $successCount++
        
    } catch {
        $errorMsg = $_.Exception.Message
        $errorLine = $_.InvocationInfo.ScriptLineNumber
        
        Write-Host ""
        Write-Host "[ERROR IN: $script]" -ForegroundColor Red
        Write-Host "Error: $errorMsg" -ForegroundColor Red
        
        # Log to error file
        "" | Out-File $errorLogPath -Append
        "=" * 80 | Out-File $errorLogPath -Append
        "SCRIPT: $script" | Out-File $errorLogPath -Append
        "TIME: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $errorLogPath -Append
        "ERROR: $errorMsg" | Out-File $errorLogPath -Append
        if ($errorLine) {
            "LINE: $errorLine" | Out-File $errorLogPath -Append
        }
        "FULL EXCEPTION:" | Out-File $errorLogPath -Append
        $_ | Out-File $errorLogPath -Append
        "=" * 80 | Out-File $errorLogPath -Append
        
        $errorCount++
    }
}

# Final summary
Write-Host ""
Write-Host ("=" * 80) -ForegroundColor Magenta
Write-Host "EXECUTION SUMMARY" -ForegroundColor Magenta
Write-Host ("=" * 80) -ForegroundColor Magenta
Write-Host "Total Scripts: $($scripts.Count)" -ForegroundColor White
Write-Host "Successful: $successCount" -ForegroundColor Green
Write-Host "Failed: $errorCount" -ForegroundColor Red
Write-Host "Error Log: $errorLogPath" -ForegroundColor Yellow
Write-Host ("=" * 80) -ForegroundColor Magenta

# Append summary to error log
"" | Out-File $errorLogPath -Append
"=" * 80 | Out-File $errorLogPath -Append
"EXECUTION SUMMARY" | Out-File $errorLogPath -Append
"Completed at: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $errorLogPath -Append
"Total Scripts: $($scripts.Count)" | Out-File $errorLogPath -Append
"Successful: $successCount" | Out-File $errorLogPath -Append
"Failed: $errorCount" | Out-File $errorLogPath -Append
"=" * 80 | Out-File $errorLogPath -Append