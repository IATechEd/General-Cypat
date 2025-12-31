#!/bin/bash
# You'll notice commands used here that don't exist;
# Check ./dealias.sh for custom commands




#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
'source' ./dealias.sh
#
# Source important environment variables
source ./vars.sh
#
# Verify permissions & Shell type
permissionCheck
shellCheck





#
# Pre-Remediation Preparation & Initial Cleanup
#
# Temporarily ensure file accessibility (by removing immutable/append-only flags)
if confirm "Ensure all files are properly writable by root (by removing immutable and append-only attributes)"; then
	echo "ℹ️: Finding and removing restrictions from files... (This may take a moment)"
	#
	# Finds and removes immutable (i) attribute, logging affected files
	find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
	awk '$1 ~ /i/ { print $2 }' |\
	xargs -r chattr -i 2>/dev/null |\
	tee "$logDir/immutable-files.txt"
	#
	# Finds and removes append-only (a) attribute, logging affected files
	find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
	awk '$1 ~ /a/ { print $2 }' |\
	xargs -r chattr -a 2>/dev/null |\
	tee "$logDir/append-only-files.txt"
	echo "
		✅: Lifted restrictions from restricted files
		(Logged to a log file for later restoration)
	"
fi
#
# Clear potentially compromised autoruns from shell startup
if confirm "Delete your user-specific & global bashrc files"; then
	rm ~/.bashrc /etc/bash.bashrc
	echo "✅: "
fi





#
# Package Repair & Cleanup
#
echo "Next up: Package Repair & Cleanup" && pause
echo "ℹ️: Note: Services like Wi-Fi, SSH, and logging may restart during this package management step."
#
# Update and Force Reinstall Critical Packages
if confirm "Reinstall/install $pkgs and update all native binaries, flatpaks and snaps"; then
	# Backup critical configs instead of deleting them (deletes here can lock you out / break logging)
	TS="$(date +%F_%H%M%S)"
	mkdir -p "$logDir/backup-$TS"
	cp -a /etc/ssh "$logDir/backup-$TS/ssh" 2>/dev/null || true
	cp -a /etc/ufw "$logDir/backup-$TS/ufw" 2>/dev/null || true
	cp -a /etc/rsyslog.conf "$logDir/backup-$TS/rsyslog.conf" 2>/dev/null || true
	cp -a /etc/rsyslog.d "$logDir/backup-$TS/rsyslog.d" 2>/dev/null || true
	echo "✅: Backed up ssh/ufw/rsyslog configs to $logDir/backup-$TS"
	# Update packages
	apt-get update
	apt-get full-upgrade --no-install-recommends
	#
	# Enable unattended upgrades
	dpkg-reconfigure --priority=low unattended-upgrades
	#
	# Force a reinstall of critical services and binaries, prioritizing new configs
	secInstall $pkgs
	#
	systemctl restart auditd
	#
	# Regenerate SSH keys
	ssh-keygen -A && ssh-keygen -f /root/.ssh/known_hosts -R localhost
	#
	# Create empty/default configuration files for binaries
	touch /etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/after.rules /etc/ufw/after6.rules /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ssh/sshd_config /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/systemd/journald.conf /etc/audit/auditd.conf /etc/audit/rules.d/audit.rules /etc/sudoers /etc/pam.d/common-password /etc/sudoers.d/* &&\
	echo '✅: Package and configurations refreshed!'
	#
	# Update flatpaks and snaps
	flatpak update -y && echo "✅: Updated flatpaks"
	snap refresh -y && echo "✅: Updated snaps"
fi
#
# Disable/Mask Insecure Services (Non-UFW)
echo "🚧: Disabling insecure services ($insecureServices)"
for service in $insecureServices; do decommission $service; done
echo '✅: Disabled and masked insecure services'
#
# Package Removals
# Uninstall insecure packages
if confirm "Remove insecure/legacy packages (e.g., telnetd, snmp, finger)" && echo "ℹ️: Review dependencies before proceeding. The following packages will be uninstalled:"; then 
	apt-get purge $insecPkgs
	apt-get autoremove
fi
#
# Uninstall hacking packages
if confirm "Remove \"hacker tools\" from the system (i.e. johntheripper, aircrack-ng, etc.)"; then 
	dpkg --purge --force-depends $crackerPkgs
	apt-get autoremove
fi
#
# Remove netcat and nc binaries manually
if confirm "Manually delete the netcat and nc binaries (to avoid breaking dependencies)"; then 
	rm /usr/bin/nc /usr/bin/netcat
fi





#
# Forensics & System Auditing
#
# Provide a small note and pause for user to read
echo "
	ℹ️: Starting collection of forensics data...
	ℹ️: Review these reports thoroughly for signs of compromise.
" && pause
#
# Log open ports
ss -tulpn | grep -v "127.0.0.1" | tee "$logDir/open-ports.txt"
#
# Log world-writable files
find / -xdev -type f -perm -o+w -not -path "/tmp/*" 2>/dev/null > "$logDir/world-writable-files.txt"
#
# Log world-readable files
find / -xdev -type f -perm -o+r -not -path "/tmp/*" 2>/dev/null > "$logDir/world-readable-files.txt"
#
# Log SUID binaries
find / -xdev -type f -perm -4000 -ls 2>/dev/null | tee "$logDir/suid-binaries.txt"
#
# Scan for Malicious PAM Hooks
echo '🚧: Scanning for possible PAM hooks (pam_exec.so usage)...'
grep -r "pam_exec.so" /etc/pam.d/ | tee "$logDir/possible-pam-hooks.txt"
#
# Scan for Unexpected Media Files
echo "🚧: Scanning for media files in home directories..."
find /home -xdev -type f -exec file --mime-type {} + | grep -iE 'audio/|video/' | tee "$logDir/media-files.txt"
#
# Scans files for keywords indicative of exfiltration or malicious intent
echo "
	🚧: Discovering and analyzing plaintext files for suspicious keywords...
	🛑: Scripts to review:
"
if confirm "Use a quick scan? (Reduced false flags and accuracy, significantly increased speed)"; then
	find / -xdev -type f 2>/dev/null | xargs file | grep "\bscript\b" | cut -d: -f1 | xargs grep -lE "$flaggedRegex" | tee "$logDir/suspect-scripts.txt"
else
	find / -xdev -type f 2>/dev/null -print0 | while IFS= read -rd "" filepath; do
		# If the file is ASCII text, check for suspicious keywords in the path OR the file content
		if file -b "$filepath" | grep -q "ASCII"; then
			if [[ "$filepath" =~ $flaggedRegex ]] || grep -qE "$flaggedRegex" "$filepath" 2>/dev/null; then
				echo "$filepath" | tee "$logDir/suspect-scripts.txt"
			fi
		fi
	done
fi
#
# Lynis System Audit
lynis audit system | tee "$logDir/lynis-audit.txt"
#
# ClamAV Malware Scan
#freshclam
#clamscan / -ior | tee "$logDir/clamscan-audit.txt"
#
# Chkrootkit Rootkit Scan
chkrootkit / | tee "$logDir/chkrootkit-audit.txt"
#
# DebSums Integrity Scan
debsums -s 2>&1 | tee "$logDir/integrity-fails.txt"





#
# Kernel Hardening
#
if confirm "Apply hardened kernel configurations"; then
	# Stage Configurations
	echo "🚧: Staging configurations to $sysctlConf"
	cp "./drop-in/kernel.conf" "$sysctlConf" && echo "✅: Staged settings to $sysctlConf"
	#
	# Apply Configurations
	echo "🚧: Applying kernel parameters..."
	sysctl -p "$sysctlConf"
	sysctl --system
	echo "✅: System kernel parameters updated successfully."
fi





#
# User and Authentication Management
#
# User & Group Auditing
echo ":information_source:: Comma-seperated entries only (i.e. \"john,jane,chris,lord_farquaad,hi123\")"
read -rp "Who is allowed on the system? (Include admins): " authorizedUsers
read -rp "Who are the admins?: " admins
read -rp "What are the groups exclusive to admins?: " adminGroups
IFS=, read -rA authorizedUsers <<< "$authorizedUsers"
IFS=, read -rA admins <<< "$admins"
IFS=, read -rA adminGroups <<< "$adminGroups"
clear
for user in $realUsers; do
    found=false
    # Never touch the currently logged-in user
    if [[ "$user" == "$(logname)" ]]; then
      continue
    fi

    #
    # Check if user is authorized, an admin or the current running user; if not, delete user.
    for authorizedUser in "${authorizedUsers[@]}"; do
        [[ "$user" == "$authorizedUser" ]] && found=true && break
    done
    if [ "$found" = false ]; then
        for admin in "${admins[@]}"; do
            [[ "$user" == "$admin" ]] && found=true && break
        done
    fi
    #
    if [ "$found" = false ]; then
        echo ":construction:: Deleting unauthorized user ($user)"
        userdel -r "$user" && echo ":white_check_mark:: Deleted unauthorized user ($user)"
    fi
    #
    # Reset
    found=false
    #
    # Check if user is admin or the current running user; if not, remove admin groups from user.
    for admin in "${admins[@]}"; do
        [[ "$user" == "$admin" ]] && found=true && break
    done
    if [ "$found" = false ]; then
      echo ":construction:: Removing administrator groups from ($user)"
      printf '%s\n' "${adminGroups[@]}" | xargs -r -n1 gpasswd -d "$user"
      echo ":white_check_mark:: Removed administrator groups from non-admin user ($user)"
    fi

done
#
# Purge Crontabs
clear
if confirm "Delete crontabs for all users (to remove persistent backdoors)"; then 
	for user in $(getent passwd | awk -F: '{ print $1 }'); do 
		crontab -u "$user" -r 
	done; 
fi
#
# Audit UID 0 Users
clear
echo "ℹ️: Checking for non-root users with UID 0."
for root in $(getent passwd | awk -F: '($3 == 0 && $1 != "root" && $1 != "nobody") { print $1 }'); do
	if ! confirm "Should ($root) have UID 0 (aka root privileges)?"; then
		usermod -u "$tempUID" "$root" && echo "✅: Demoted user ($root) to UID $(($tempUID + 1))." && (( tempUID-- ))
	fi
done
#
# Enforce Password Quality Rules (PAM)
clear
if confirm "Would you like to enforce strong password quality rules?"; then
	# Install pwquality policy
	install -m 0644 ./echo-in/pwquality.conf /etc/security/pwquality.conf
	echo "✅: Installed pwquality.conf"
	# Backup and replace common-password with our hardened version
	cp -p /etc/pam.d/common-password "/etc/pam.d/common-password.bak.$(date +%F_%s)"
	install -m 0644 ./echo-in/common-password /etc/pam.d/common-password
	echo "✅: Enforced password quality rules in PAM"
	#
	# Reject sign-ins for users with no password
	sed -i 's/\bnullok\b//g' /etc/pam.d/common-auth
	#
	# Enforce standard strong password hashing algorithm
	if grep -Eq '^[[:space:]]*#?[[:space:]]*ENCRYPT_METHOD' /etc/login.defs; then
		# Replace any currently defined hashing method with SHA512
		sed -i 's/^[[:space:]]*#\?[[:space:]]*ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/' /etc/login.defs
	else
		# ...otherwise, append.
		echo "ENCRYPT_METHOD SHA512" >> /etc/login.defs
	fi
fi
#
# Enforce Password Age Policies
if confirm "Enforce password age requirements (Min: 7 days, Max: 90 days)"; then
	# Apply to non-system users (UID >= 1000)
	for user in $(getent passwd | awk -F: '$3 >= 1000 {print $1}'); do 
		chage -m 7 -M 90 -W 14 "$user"
	done
	#
	# Apply global defaults via login.defs
	# Idempotently set login.defs defaults
	if grep -Eq '^[[:space:]]*#?[[:space:]]*PASS_MAX_DAYS' /etc/login.defs; then
		sed -i 's/^[[:space:]]*#\?[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
	else
		echo "PASS_MAX_DAYS   90" >> /etc/login.defs
	fi
	if grep -Eq '^[[:space:]]*#?[[:space:]]*PASS_MIN_DAYS' /etc/login.defs; then
		sed -i 's/^[[:space:]]*#\?[[:space:]]*PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
	else
		echo "PASS_MIN_DAYS   7" >> /etc/login.defs
	fi
	if grep -Eq '^[[:space:]]*#?[[:space:]]*PASS_WARN_AGE' /etc/login.defs; then
		sed -i 's/^[[:space:]]*#\?[[:space:]]*PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs
	else
		echo "PASS_WARN_AGE   14" >> /etc/login.defs
	fi

  echo "✅: Enforced password aging policies (users + login.defs defaults)"
fi





#
# Firewall (UFW) & Service Configuration
#
# Default Rules
echo "Next up: Firewall & Service Configuration" && pause
echo "🚧: Configuring UFW and Services..."
ufw enable --force
ufw default deny incoming
ufw default allow outgoing
if confirm "Does this machine use SSH?"; then
	read -rp "What port does SSH listen on?: " port
	ufw allow in "$port"
else
	decommission ssh 22/tcp both
	decommission sshd 22/tcp both
fi
#
# Web Server (HTTP/HTTPS)
if confirm "Is this machine a web server or host an API of any sort? (Ports 80, 443, 8080)"; then
	ufw allow in 80/tcp
	ufw allow in 443/tcp
	ufw allow in 8080/tcp
	sysdpatch "apache2"
	mkdir /etc/apache2/conf-enabled
	cp ./echo-in/apache2.conf /etc/apache2/conf-enabled/99-security.conf
	#
	# Wordpress Scanning
	if confirm "Does the webserver use Wordpress"; then
		# Install Ruby and dev tools
		secInstall wordpress ruby-full build-essential libcurl4-openssl-dev -y
		#
		# Install WPScan as a system tool
		gem install wpscan
		#
		# Remove building dependencies
		apt-get remove build-essential libcurl4-openssl-dev -y
		apt-get autoremove
		#
		# Run the scan
		read -rp "What port is the webserver with Wordpress on?: " port
		wpscan --url "http://127.0.0.1:$port" --enumerate p | tee "$logDir/wordpress-vulns.txt"
	fi
else
	decommission apache2
	decommission nginx
fi
#
# FTP (VSFTPD)
if confirm "Does this machine use VSFTPD (FTP)? (Ports 21, 20, 40000-40100)"; then
	ufw allow in 20:21/tcp
	ufw allow 40000:40100/tcp
else
	decommission vsftpd 21/tcp both
	decommission vsftpd 20/tcp both
fi
#
# Samba/SMB/NMB
if confirm "Does this machine use Samba/SMB/NMB?"; then
	ufw allow in 445/tcp
else
	decommission smbd 445/tcp both
	decommission nmbd 445/tcp both
fi
#
# Network Filesystem (NFS/RPCBIND)
if confirm "Does this machine use Network Filesystem/nfs-server/rpcbind?"; then
	ufw allow in 2049/tcp
else
	decommission nfs-server 2049/tcp both
	decommission rpcbind 2049/tcp both
fi
#
# Email Server (Postfix/Sendmail)
if confirm "Does this server send and host emails? (postfix/sendmail) (Ports 25, 587)"; then
	ufw allow in 25/tcp
	ufw allow in 587/tcp
else
	decommission postfix 25/tcp both
	decommission postfix 587/tcp both
	decommission sendmail 25/tcp both
	decommission sendmail 587/tcp both
fi
#
# Rsync
if confirm "Does this server legitimently use rsync to sync files to and from the network? (Port 873)"; then
	ufw allow in 873/tcp
else
	decommission rsyncd 873/tcp both
fi
#
# Database (MySQL/MariaDB/PostgreSQL)
if confirm "Does this server need MySQL/MariaDB/PostgreSQL?"; then
	sysdpatch mysql
	sysdpatch mariadb
	sysdpatch postgresql
	if confirm "Should the database be open to other servers/machines?"; then
		ufw allow in 3306/tcp
		ufw allow in 5432/tcp
	fi
else
	decommission mysql 3306/tcp both
	decommission mariadb 3306/tcp both
	decommission postgresql 5432/tcp both
fi
#
# Printing (Avahi/CUPS)
if confirm "Will you be printing anything (avahi-daemon/cups) (Ports 631, 5353)"; then
	ufw allow in 631/tcp
	ufw allow in 5353/udp
else
	decommission cups 631/tcp both
	decommission avahi-daemon 5353/udp both
fi
#
# Databases (NoSQL/Cache)
if confirm "Does this server use NoSQL or Caching (Redis/MongoDB/Memcached)?"; then
	ufw allow in 6379/tcp # Redis
	ufw allow in 27017/tcp # MongoDB
else
	decommission redis-server 6379/tcp both
	decommission mongodb 27017/tcp both
	decommission memcached 11211/tcp both
fi
#
# Remote Desktop/GUI Management
if confirm "Does this machine require Remote Desktop (VNC/RDP/Cockpit)?"; then
	ufw allow in 9090/tcp # Cockpit
	ufw allow in 3389/tcp # RDP
else
	decommission vncserver 5900/tcp both
	decommission cockpit 9090/tcp both
	decommission xrdp 3389/tcp both
fi
#
# Time Sync (NTP)
if confirm "Does this machine act as an NTP Server for others? (Port 123)"; then
	ufw allow in 123/udp
else
	# Keep the client, but aren't a server so stop requests from third-parties
	ufw deny in 123/udp
fi
#
# Apply SystemD drop-ins for uncovered services
sysdpatch cron
sysdpatch mosquitto
sysdpatch systemd-udevd
#
# Restart SystemD daemon to apply new drop-in configurations
systemctl daemon-reload
for s in apache2 cron mysql mariadb postgresql mosquitto systemd-udevd; do
	systemctl try-restart "$s" 2>/dev/null || true
done





#
# Filesystem Permission Fix
#
# Add Sticky Bit to world-writable directories
find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} +
#
# Deorphan files (for files with an invalid owner user, change owner to root)
find / -xdev \( -nouser -o -nogroup \) -exec chown -h root:root {} +
#
# Remove broken symlinks
find / -xtype l -exec rm {} +
#
# Password file permission remediation
echo "🚧: Verifying critical file permissions"
chown root:root /etc/passwd /etc/sudoers
chown root:shadow /etc/shadow /etc/gshadow
chmod 640 /etc/shadow /etc/gshadow
chmod 644 /etc/passwd /etc/group
chmod 440 /etc/sudoers
stat /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers





#
# Lockout policies
#
# Lock out an account temporarily with 3 consecutive bad passwords
if confirm "Enable account lockout policies"; then
	cp ./drop-in/faillock /usr/share/pam-configs/faillock
	cp ./drop-in/faillock_reset /usr/share/pam-configs/faillock_reset
	cp ./drop-in/faillock_notify /usr/share/pam-configs/faillock_notify
	pam-auth-update --package
fi
# Disable guest log on with lightdm
sed -i 's/^# allow-guest.*/allow-guest=false/' /etc/lightdm/lightdm.conf 2>/dev/null
#
# Disable automatic log on with lightdm
sed -i 's/^# AutomaticLogin.*/AutomaticLogin=false/' /etc/lightdm/lightdm.conf 2>/dev/null







#
# Final Cleanup & Exit
#
# Restore File Restrictions (if they were removed)
if confirm "Restore the original immutable and append-only file restrictions"; then
	if [[ -s ./logs/immutable-files.txt ]]; then
		for file in $(cat "./logs/immutable-files.txt"); do
			chattr +i "$file"
		done
		echo "✅: Restored immutable attributes."
	fi
	if [[ -s ./logs/append-only-files.txt ]]; then
		for file in $(cat "./logs/append-only-files.txt"); do
			chattr +a "$file"
		done
		echo "✅: Restored append-only attributes."
	fi
fi
#
# Print Final Notes
clear
echo "$exitSummary"
exit 0