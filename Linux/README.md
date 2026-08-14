# Hardening Script(s)

## Script Execution Flow

- Run `forensics.sh`
- Review `forensic.sh`'s log file
- Run `attr-mgr.sh` (select remove mode)
- Run `general.sh`
- Run scripts inside `./service-scripts` where applicable
- Run `attr-mgr.sh` (select restore mode)
- Run `forensics.sh`
- Review `forensic.sh`'s log file (again)

## Gameplan

This is the order of operations on gameday. Follow it top to bottom.

1. Read this README - understand the scenario and note any unique requirements.
2. Answer the Forensics Questions **before** making any changes to the system.
   Even a simple update can make forensics questions impossible to answer.
3. Run updates/upgrades and enable unattended-upgrades.
4. Prep for the scripts - run them with `sudo bash <script>.sh`.
5. Baseline the system - run `general.sh` and review `attr-mgr.sh` audit output.
   Manually check for packages outside the base install and non-root-owned files
   in `/etc`: `find /etc ! -user root`.
6. Users & groups - `general.sh` handles user/group auditing. Lock the root
   account (`passwd -l root`) and set its shell to nologin
   (`chsh -s /usr/sbin/nologin root`) if the scenario allows.
7. Run the service scripts in `./service-scripts` for any services in play
   (see Critical Services below).
8. Point scrounging:
   - Check `.bashrc`, `/etc/hosts`, and remove `.forward`, `.netrc`, `.rhosts`
     from `/home`.
   - Find SUIDs: `find / -type f -perm -4000`
   - Find world-writable files: `find / -type f -perm -002 ! -path "/proc/*" 2>/dev/null`
   - Block USB storage: `echo "install usb-storage /bin/true" > /etc/modprobe.d/usb.conf`
   - Review `ss -tulpn`, `who`, `w`, `last`, `ps aux --sort=-%cpu | head`
9. Reboot to apply kernel updates.

## Critical Services

Harden any of the following that are present, using the docs in
`./critical-services` and the matching `./service-scripts` script.

- SSH (22) - [critical-services/ssh.md](critical-services/ssh.md), `service-scripts/ssh.sh`
- (S)FTP (21) - [critical-services/sftp.md](critical-services/sftp.md), `service-scripts/vsftpd.sh`
- Apache (80, 443) - [critical-services/apache.md](critical-services/apache.md), `service-scripts/apache.sh`
- Nginx (80, 443) - [critical-services/nginx.md](critical-services/nginx.md), `service-scripts/nginx.sh`
- MySQL/MariaDB (3306) - [critical-services/mysql.md](critical-services/mysql.md), `service-scripts/sql.sh`
- PostgreSQL (5432) - [critical-services/postgresql.md](critical-services/postgresql.md), `service-scripts/sql.sh`
- PHP - [critical-services/php.md](critical-services/php.md)
- Docker (2375, 2376) - [critical-services/docker.md](critical-services/docker.md)
- NFS (2049) - [critical-services/nfs.md](critical-services/nfs.md)
- Samba (445, 139) - [critical-services/samba.md](critical-services/samba.md)
- SMTP (25, 587) - [critical-services/smtp.md](critical-services/smtp.md)

## Manual Auditing

### Software Updates

- Ensure your repositories are secure and untampered
- Update repository cache
- Upgrade packages
- Upgrade snaps and flatpaks (if applicable)
- Remove unpermitted software as directed by your scenario/documentation
- Ensure there are no unfamiliar/unnecessary scripts being ran via crontabs, cron, or SystemD timers and services.

### Ensure your shell isn't compromised

- Backslash escape, quote, or use absolute paths to binaries for important commands
- Check `/etc/bash.bashrc` & `~/.bashrc` for suspicious commands

### Secure Kernel Configurations

- Enable `SYN cookies` to prevent a form of DoS
- Log martian IPs ("Impossible" IPs)
- Disable `IPv6` if it's not needed
- Disable `IP forwarding` if it's not needed

### Check users, user groups, shells, passwords and user IDs

- Ensure `root` user is disabled.
- Ensure users have only the neccessary permissions
- Ensure users have only the neccessary groups
- Ensure only `root` has `UID 0`
- Ensure only recognized users are on the systemctl
- Ensure passwords are as documented
- Ensure passwords (including MySQL/MariaDB/PostgreSQL user passwords) are secure, not in wordlists
  like `rockyou.txt` or crackable via dictionary attack
- Ensure ALL password hashes are in `/etc/shadow` and **NOT** `/etc/passwd`

### `/etc/login.defs` configurations

- Set `UMASK` to `077` (`027` if `077` is too strict, and `022` if `027` is too strict).
- Set `ENCRYPT_METHOD` to `YESCRYPT` (`SHA-512` if `YESCRYPT` isn't available)

### Ensure all directories and files have correct permissions

- `/boot/` is preferably mounted as read-only (AFTER YOU RUN UPDATES.)
- `/usr/` is preferably is mounted as read-only (AFTER YOU RUN UPDATES.)
- `/etc/shadow` and `/etc/gshadow` are `600` and owned by `root:shadow`
- `/etc/passwd`, `/etc/group` and `/etc/sshd_config` are `644` and owned by `root:root`
- `/etc/ssh/sshd_config.d` should be `700` and owned by `root:root`

### Check the firewall

- Ensure it's active
- Ensure outgoing packets are allowed by default
  - Denied by default is great but also is prone to breakage and hassle.
- Ensure incoming packets are denied by default
- Ensure allowed incoming/outgoing packets are whitelisted
- Block ICMP pings and ICMP timestamp request and reply requests
  - Do **NOT** block all ICMP requests in general; breaks basic networking.

### Check `/etc/ssh/sshd_config` for secure configurations

- Disable root login
- Disable `X11 forwarding`
- In competition environments its preferable to keep `PasswordAuthentication on`; realistically, use GPG
  keys and keep `PasswordAuthentication off`.

### Web server vulnerabilities

- Is there a password field, or a commenting function? Test it for common injection vulnerabilities
- Disable PHP file parsing on your webserver if not needed
- Ensure the webserver does NOT show a file tree and/or enumerate files in a directory when there no `index.html`
- Ensure the webserver does not leak software versions
- Ensure the webserver does not follow symlinks
- Update Wordpress themes and external plugins (if applicable)

### Restrict systemd service units with only the neccessary permissions

- Just apply sandboxing in general.
- See [this page](https://docs.rockylinux.org/9/guides/security/systemd_hardening) for more information

### PAM configuration

- Ensure `PAM` uses proper password quality checks, (i.e. cannot reuse the past 3 passwords, has to have `x` amount of
  symbols/numbers/uppercases/lowercases, etc.)
- Ensure `PAM` is not hooked with a malicious module / malicious `pam_exec.so` script
