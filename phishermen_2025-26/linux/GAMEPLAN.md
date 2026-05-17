# Gameplan

This is my official gameplan for competing in CyberPatriot for Linux. I will follow this gameplan on "gameday" to the "T", and put my full faith in it! All questions I may have were answered through extensive research.

---

1. Read the README.md
- Understand the scenario
- Take note of any unique requirements

2. Answer the Forensics Questions
- Before making any changes to the system, answer the Forensics Questions
- Any changes to the system may render the Forensics Questions impossible to answer -- even something as simple as an update!

3. Updates
- Run updates and upgrades: `sudo apt update && sudo apt upgrade`
- Set updates to auto-update (through the GUI)

4. Prep the system for the script
- Reset $PATH variable: `$PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin`
- Reset $BASE variable: `$BASE="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &>/dev/null && pwd )"`
- Ensure the script is ran with `sudo`

5. Baseline
- Copy the appropriate *baseline/* directory to the machine
- Run: `rsync -av --backup --suffix=.bak /baseline/etc/ /etc/` (replace `/baseline/etc/` with the path to your files, which you likely stored on the desktop)
- Find manually installed packages: `comm -23 <(apt-mark showmanual | sort -u) <(gzip -dc /var/log/installer/initial-status.gz | sed -n 's/^Package: //p' | sort -u) | tee "$BASE/manually-installed"`, action appropriately
- Find other non-base packages: `apt list --installed | grep -vxf "$BASE/rc/pkgorig.txt"`, action appropriately
- Find world-readable files: `find / -perm -002`, action appropriately

6. Users & Groups
- Copy the regular users to a file called `users.txt`
- Copy the admin users to a file called `admins.txt`
- **DO NOT PLACE YOUR USER INTO EITHER OF THESE FILES**
- Run the `auth.sh` script, which will properly configure all users **COME BACK TO HERE**
- Lock root account: `passwd -l root`
- Change root shell: `chsh -s /usr/sbin/nologin root`

7. Run various other scripts to get points:
 - `./scripts/firewall-network.sh`
   - Ensure firewall is properly configured for your service, if applicable
   - Check firewall through GUI, if time allows
 - `./scripts/logging-auditing.sh`
 - `./scripts/os.sh`
 - `./scripts/perms.sh`
 - `./scripts/service_analysis.sh`
 - `./scripts/software.sh`

8. Updates
- Run updates through the GUI AND command line (`sudo apt update ** sudo apt full-upgrade -y`)
- Turn on auto-updates through GUI

9. Reboot to apply kernel updates
- Add to `/etc/postfix/main.cf`: `inet_interfaces = loopback-only`, then run `systemctl restart postfix`
- Audit `/etc/skel` contents: `ls -la /etc/skel`
- Reboot: `reboot`

10. Package and service management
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

11. Critical Service security
- You will need to harden the critical services in the README **AND** run the script in `scripts/services/`
- (S)FTP (Port: 21) - [Critical Services/(s)ftp.MD](Critical%20Services/(s)ftp.MD)
- Apache (Ports: 80, 443) - [Critical Services/apache.MD](Critical%20Services/apache.MD)
- Docker (Ports: 2375, 2376) - [Critical Services/docker.MD](Critical%20Services/docker.MD) **NOTE IF DOCKER IS ON SYSTEM THEN CONFIRM IT IS IN README**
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
 - Run: `echo "install usb-storage /bin/true" > /etc/modprobe.d/usb.conf`
 - Run and analyze: `find / -type d -perm -0002 ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null`
 - Catch some last malware
```
ss -tulpn
who
w
last
ps aux --sort=-%cpu | head
ps aux --sort=-%mem | head
journalctl -p 3 -xb
```
 - Check all of these files to ensure they don't look bad (throw them into GPT if you don't know what to look for)
```
/etc/sudoers
/etc/sudoers.d/*
/etc/passwd
/etc/shadow
/etc/group
/etc/hosts.allow
/etc/hosts.deny
/etc/ssh/sshd_config
/etc/crontab
/etc/cron.*
/etc/fstab
/etc/resolv.conf
/etc/apt/sources.list
/etc/apt/apt.conf.d/*
/etc/pam.d/*
```
