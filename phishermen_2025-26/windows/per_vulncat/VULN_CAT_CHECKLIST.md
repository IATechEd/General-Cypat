# Vuln Cat Checklist

This checklist makes sure we cover all vulnerability categories

Account Policy: Covered by #10
Application Security: Covered by #12 (browser-specific), 
Application Updates: Covered by #2
Defensive Countermeasures: Covered by #10
Forensic Questions: Covered by #4
Local Policy: Covered by #10
Malware: Covered by #13
Operating System Updates: Covered by #9 & manual updates, if time allows
Prohibited Files: Covered by #14
Service Auditing: Covered by #6 & #10
Uncategorized Operating System Settings: 
Unwanted Software: Covered by #6
User Auditing: Covered by #11

## Gameplan

**Set-Up**
1. Read the README.md (take note of critical services, as well as other stuff which may net points)
2. Update all applications that need to be updated
3. Take a photo (with your phone) of the admins/users and their passwords
**Getting Into It**
4. Answer Forensics questions (if this takes longer than 5 minutes, ask for help!)
5. Go to the search bar, and search for "Security at a glance"; once in, ensure everything looks good (and run a scan)
6. Go to the search bar, and search for "Apps and features"; once in, ensure only allowed apps are left (and the C++ stuff and VMWare Tools)
7. Download this repository to the target machine
8. Open powershell as `Administrator`
9. Run: `Set-ExecutionPolicy Bypass -Scope Process -Force`
10. Run: `import_baselines.ps1`
11. Run: `user_auditing.ps1`
12. Run: `harden_browser.ps1`
13. Run: `malware_checker.ps1 -Interactive`
14. Run: `Get-ChildItem "C:\Users" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\AppData\\' }`

Slightly misc:
`admin_templates.ps1`
