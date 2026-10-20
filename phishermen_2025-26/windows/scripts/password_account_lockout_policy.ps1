
$inf = @"
[System Access]
; ----- Password Policy -----
PasswordHistorySize = 24
MaximumPasswordAge = 60
MinimumPasswordAge = 1
MinimumPasswordLength = 10
PasswordComplexity = 1
ClearTextPassword = 0
PasswordExpiryWarning = 14
CachedLogonsCount = 4

; ----- Account Lockout Policy -----
LockoutDuration = 30
LockoutBadCount = 10
ResetLockoutCount = 30

[Version]
signature="`$CHICAGO`"
Revision=1
"@

# Write template to disk
$path = "$env:TEMP\account_policy.inf"
$inf | Out-File -Encoding ASCII -FilePath $path

# Apply the template to the local security policy database
secedit /configure /db "$env:TEMP\secpol.sdb" /cfg $path /areas SECURITYPOLICY

# Force policy update
gpupdate /force

Write-Host "Password Policy and Account Lockout Policy successfully applied." -ForegroundColor Green
