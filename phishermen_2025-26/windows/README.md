# CyberPatriot: Windows Edition

The command you're looking for is: `Set-ExecutionPolicy Bypass -Scope Process -Force`

**NOTE**: I am currently working through testing and putting this together. If it is on this list, I have tested it and it works. __Please follow the checklist EXACTLY__. Thanks!

## Manual Usage

1. Read the README.md (take note of critical services, as well as other stuff which may net points)
2. Take a photo (with your phone) of the admins/users and their passwords
3. Answer Forensics questions (if this takes longer than 5 minutes, ask for help!)
4. Download this repository to the target machine
5. Open powershell as `Administrator`
6. `cd` into the `windows\scripts` folder (in this repository)
7. Run: `Set-ExecutionPolicy Bypass -Scope Process -Force`
8. Run: `.\user_group.ps1`
9. Go to the search bar, and search for "Security at a glance"; once in, ensure everything looks good (and run a scan)
10. Go to the search bar, and search for "Apps and features"; once in, ensure only allowed apps are left (and the C++ stuff and VMWare Tools)
11. If RDP is allowed, run: `.\rdp.ps1 -AllowRDP -AllowedRDPUsers "Administrator","jdoe","bsmith"` where the `AllowedRDPUsers` are the admins, as per the README.md. If RDP is NOT allowed to run, run: `.\rdp.ps1`
12. Run `users_rights.ps1`
    ```
    line 73, "&" not allowed - FIXED AND RETESTED BY ALEX, ALL GOOD
    ```
13. Go through the `MALWARE_HUNTING_CHECKLIST.md`
14. Run: `recovery.ps1`
    ```
    takes too long. Implement progress bar or something - SUCK IT UP, BUTTERCUP, PER ALEX, ALL GOOD
    ```
15. Run: `event_logs.ps1`; Note: after running, wait 30s and then press enter on your keyboard
    ```
    You have to press enter after a certain period of time, otherwise you're stuck there - README NOTE ADDED BY ALEX, ALL GOOD
    ```
16. Run: `audit_policy.ps1`
    ```
    Lot's of successes, but they're vauge. Auditpol fails, only one command permitted per execution. Say __what__ command was completed successfully - YES, VAGUE BUT I DON'T THINK THAT MATTERS; AUDITPOL NO LONGER FAILS, PER ALEX ALL GOOD
    ```
17. Run: `password_lockout_audit_network.ps1`
    ```
    "an extended error has occured"

    don't know what's causing it, but log is %windir%\security\scesrv.log

    - STOPPED USING SECEDIT, CHANGED TO net acccounts, ALL GOOD, PER ALEX
    ```
18. Run: `local_policy.ps1`
19. Run: `network_sharing.ps1`
20. Run: `network_services.ps1`; **make sure you comment out any lines relating to your critical service(s)**
    ```
    "Cannot overwrite variable PID because it is read-onlt or constant"
    $pid = $entry.PID

    - FIXED, PER ALEX
    ```
21. Run: `deep_network.ps1`
22. Run: `scheduled_tasks.ps1`
    ```
    CSSClient & TeamID task.
    Lot's of error because windows has a lot of default tasks - PROBABLY FIXED, DIDNT BRAKE ANYTHING, PER ALEX ALL GOOD
    ```
23. Run: `startup_autoruns.ps1`
24. Run: `services.ps1`
    ```
    Automatically disables scoring client - NOT ON MY MACHINE.. I AM THINKING IT WAS DUE TO THE scheduled_tasks.ps1 AND YOU JUST DIDNT REALIZE; ALL GOOD, PER ALEX
    ```
25. Run: `windows_defender.ps1`
    ```
    Lines 46-56 fail with error "0x800106ba"
    Full scan & quick scan both fail.
    Enabling MAPS failed
    Signature update interval failed - FIXED, PER ALEX
    ```
26. Run: `malware_hunt.ps1`, throw the output into ChatGPT and ask "Anything suspicious with the critical service(s) <your critical service>?"
27. Run: `hunt_and_kill.ps1`
28. Run: `browser.ps1 -AllowedBrowsers @("<your allowed browser>")`
29. Run: `ie.ps1`, if you should have Internet Explorer on your computer (and skil the above step)
30. Run: `uninstall_software.ps1`; **NOTE: if popups appear to uninstall services you think should be needed (which will definitelly happen), DO NOT PROCEED; CLICK CANCEL**
31. Run: `disk_cleanup.ps1`
32. Run: `disable_system_restore.ps1`
33. Run: `windows_update.ps1`
34. Run: `admin_templates.ps1`
35. Run: `services_in_depth.ps1 -Service <service(s)>`
36. Run: `random.ps1` **NOTE: don't be afraid to run this; though, do select "y" for manual deletion**
37. Run: `final_stuff.ps1`
38. Run: `Set-ExecutionPolicy Bypass -Scope Process -Force`
39. Run: `powershell.ps1` - this removed a few points, I will figure out what that is
