# CyberPatriot: Linux Edition

## Gameplan

See the full-on gameplan in `GAMEPLAN.md`; this has a bit different stuff that may be risk; only come here if you have exhaused the main gameplan.

---

**TODO:**
- Modify the gameplan to work for all flavors of Linux
- Write scripts to do many of the elements in the gameplan, and then link to those scripts. For now, everything will be manual.
- Secure sysctl.conf with https://www.cyberciti.biz/faq/linux-kernel-etcsysctl-conf-security-hardening/
- Test, test, test!
---

1. Read the README.md
- Understand the scenario
- Take note of any unique requirements

2. Answer the Forensics Questions
- Before making any changes to the system, answer the Forensics Questions
- Any changes to the system may render the Forensics Questions impossible to answer -- even something as simple as an update!

3. Updates
- Run updates and upgrades: `sudo apt update && sudo apt upgrade`
- Set updates to auto-update: **TODO** (can be done through the GUI)

4. Prep the system for the script
- Reset $PATH variable: `$PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin`
- Reset $BASE variable: `$BASE="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &>/dev/null && pwd )"` **See if this is needed**
- Ensure repository URLS match the specific distro release or version (`/etc/apt/sources.list`)
- Ensure the script is ran with `sudo`

4. Baseline
- Copy the appropriate *baseline/* directory to the machine
- Run: `rsync -av --backup --suffix=.bak /cp-baseline/etc/ /etc/` (replace `/baseline/etc/` with the path to your files, which you likely stored on the desktop)
- Find manually installed packages: `comm -23 <(apt-mark showmanual | sort -u) <(gzip -dc /var/log/installer/initial-status.gz | sed -n 's/^Package: //p' | sort -u) | tee "$BASE/manually-installed"`, action appropriately
- Find other non-base packages: `apt list --installed | grep -vxf "$BASE/rc/pkgorig.txt"`, action appropriately
- Find world-readable files: `find / -perm -002`, action appropriately

5. Users & Groups
- Copy the regular users to a file called `users.txt`
- Copy the admin users to a file called `admins.txt`
- Run the `auth.sh` script, which will properly configure all users **COME BACK TO HERE**
- Lock root account: `passwd -l root`
- Change root shell: `chsh -s /usr/sbin/nologin root`
- Check the /etc/passwd file
    - Look for any repeating UID or GID
    - Make sure no programs have a /bin/sh or /bin/bash
    - Only root should have a UID and GID of 0
- Check sudoers files: `/etc/sudoers` and `/etc/sudoers.d`
    - Make sure that there are no NOPASSWD values set
    - Change all of them to ALL=(ALL:ALL) ALL
- Check the `/etc/passwd` file
    - Look for any repeating UID or GID
    - Make sure no programs have a /bin/sh or /bin/bash
    - Only root should have a UID and GID of 0
- Check the /etc/group file and manage the groups

6. Backdoor and Malware hunting
- Check cron jobs: 
    - crontab -l
    - /var/spool/cron/crontabs
    - /etc/anacrontab
    - /var/spool/anacrontab
    - check /etc/cron.*
    - ls -aR /etc/cron.*
    - crontab -u {user} -l (for each user)
- Look for unusual users or users with UID 0 (root privs): `awk -F: '$3 == 0 {print}' /etc/passwd`
- Check init files: `/etc/init` and `/etc/init.d`
- Check for unexpected SSH keys: `cat ~/.ssh/authorized_keys`
- Check SSH logs: `journalctl -u ssh` or `grep 'sshd' /var/log/auth.log`
- Scan for hidden files: `find / -type f -name ".*" -ls 2>/dev/null` and `find / -type d -name ".*" -ls 2>/dev/null`
- Analyze running processes: `ps auxf` and `top` and `htop`
- Check listening ports: `ss -tuln` and `netstat -tulnp` and `lsof -i`
- Check systemd services: `systemctl list-units --type=service`
- **Compare md5s of binaries baselined to md5s of binaries on the system in a script**: /bin, /sbin, /usr/bin, /usr/sbin
    - Look for bin folders in odd places: `find / -type d -name "*bin" 2>/dev/null`
    - Look for binaries with uncommon perms or owners: `find / -type f -perm /111 -exec ls -l {} + 2>/dev/null | grep -vE '^[-d]r.xr.xr.x'`
    - Check for binaries not in your PATH: `find / -type f -executable ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | grep -vFf <(echo $PATH | tr ':' '\n')`
    - Check for hidden (dotfile) binaries: `find / -type f -name ".*" -executable 2>/dev/null`
- Instead of the above, maybe use coreutils: `dpkg -V coreutils`
- ALso, use `which` and `type` on common binary names
- CHeck for binaries in unusual locations
- Check permissions & setuid bits: `find / -perm -4000 2>/dev/null`
- Run debsums, dpkg -S

7. Updates
- Run updates through the GUI AND command line (confirm this is necessary)
- Turn on auto-updates

8. Reboot to apply kernel updates
- Add to `/etc/postfix/main.cf`: `inet_interfaces = loopback-only`, then run `systemctl restart postfix`
- Audit `/etc/skel` contents: `ls -la /etc/skel`
- Reboot: `reboot`

9. Package and service management
- Review APT repository configurations:
```
ls -l /etc/apt/sources.list /etc/apt/sources.list.d/
cat /etc/apt/sources.list
cat /etc/apt/sources.list.d/*.list
```
- Check `apt-key list`
- Check `systemctl list-units`
- Check `/etc/systemd` and `/home/<user>/.config/systemd`
- Check `apt-cache policy`

10. System hardening (PAM, Sysctl, Sudoers, Polkit, Bootloader, etc.)
- rkhunter
- lynis
- linpeas
- linenum
- debsums
- ansible
- polkit
- nessus (maybe)
- AppArmor
- SELinux
- Auditd
- clamav
- OSSEC

11. Critical Service security
- You will need to harden the critical services in the README
- (S)FTP (Port: 21) - [Critical Services/(s)ftp.MD](Critical%20Services/(s)ftp.MD)
- Apache (Ports: 80, 443) - [Critical Services/apache.MD](Critical%20Services/apache.MD)
- Docker (Ports: 2375, 2376) - [Critical Services/docker.MD](Critical%20Services/docker.MD)
- MySQL (Port: 3306) - [Critical Services/mysql.MD](Critical%20Services/mysql.MD)
- NFS (Port: 2049) - [Critical Services/nfs.MD](Critical%20Services/nfs.MD)
- NGINX (Ports: 80, 443) - [Critical Services/nginx.MD](Critical%20Services/nginx.MD)
- PHP (Port: N/A, integrated with web server) - [Critical Services/php.MD](Critical%20Services/php.MD)
- PostgreSQL (Port: 5432) - [Critical Services/postgresql.MD](Critical%20Services/postgresql.MD)
- Samba (Ports: 445, 139) - [Critical Services/samba.MD](Critical%20Services/samba.MD)
- SMTP (Ports: 25, 587) - [Critical Services/smtp.MD](Critical%20Services/smtp.MD)
- SSH (Port: 22) - [Critical Services/ssh.MD](Critical%20Services/ssh.MD)

12. File and directory permissions
- Determine the necessary file and directory permissions of files and directories, and run a file to change them
- Check files with special attributes: `getfacl -Rs /home /etc /var | less`
- Find SUIDs on the entire system: `find / -type f -perm -4000`
- Check sensitive file permissions (world-writable, misconfigured, etc.): `find / -type f -perm -2 ! -path "/proc/*" 2>/dev/null`

13. Point Scrounging
- **Web Browser**
    - Update the web browser
    - Set secure settings: **TODO**
- **Find Bad Files**
    - Check `.bashrc`
    - Check hosts files: `/etc/hosts` and `/etc/hosts.allow` and `/etc/hosts.deny`
    - Remove `.forward`, `.netrc`, `.rhosts` files from `/home` dir
    - Audit non-root owned files/dirs in `/etc`: `find /etc ! -user root`
    - Find shell scripts in system directories (`*.sh`): `find /etc -type f -name "*.sh"` and `find /usr -type f -name "*.sh"`
    - Scan for unauthorized media files (MP3, MP4, etc.): `find /home / -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.avi" \) 2>/dev/null`
    - Check for bad stuff in `/etc/php`