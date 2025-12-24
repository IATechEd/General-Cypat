#!/bin/bash
# You'll notice commands used here that don't exist;
# Check ./dealias.sh for custom commands




# ------------------------------------------------------------------------------
# --- 1. Environment Setup & Logging -------------------------------------------
# ------------------------------------------------------------------------------
## 1.1. Source alias-masking functions for security & convenience
'source' ./dealias.sh
#
## 1.2. Source important environment variables
source ./vars.sh
#
## 1.3. Start logging the terminal session without control characters (TERM=dumb)
#sessionlog
#
## 1.4. Permission Check
if [[ "$EUID" -ne 0 ]]; then
	echo "
		❌: This script must be run with root and in Bash.
		ℹ️: Use /usr/bin/sudo /usr/bin/bash ./main.sh
	"
	pause
	exit 1
else
	echo "ℹ️: Script is running as root."
fi
#
## 1.5. Shell Type Verification
if [ -z "$BASH_VERSION" ]; then
    echo "❌: This script must be ran in Bash."
    exit 4
else
    echo "✅: Shell Confirmed as Bash."
fi





# ------------------------------------------------------------------------------
# --- 2. Pre-Remediation Preparation & Initial Cleanup -------------------------
# ------------------------------------------------------------------------------
## 2.1. Temporarily ensure file accessibility (by removing immutable/append-only flags)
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
# 2.2. Clear potentially compromised autoruns from shell startup
if confirm "Move \"~/.bashrc\" and \"/etc/bash.bashrc\" to their *.bashrc~ counterparts"; then
	mv ~/.bashrc ~/.bashrc~ 2>/dev/null
	mv /etc/bash.bashrc /etc/bash.bashrc~ 2>/dev/null
	echo "✅: Moved bash configuration files."
fi





# ------------------------------------------------------------------------------
# --- 3. Package Repair & Cleanup ----------------------------------------------
# ------------------------------------------------------------------------------
echo "Next up: Package Repair & Cleanup"
pause
echo "ℹ️: Note: Services like Wi-Fi, SSH, and logging may restart during this package management step."
#
## 3.1. Update and Force Reinstall Critical Packages
if confirm "Reinstall/install $pkgs, update all native binaries, flatpaks and snaps"; then
	# Remove old/potentially malicious configurations for critical services
	rm /etc/ssh/* /etc/ufw/* /etc/rsyslog.d/* /etc/rsyslog.conf
	#
	# Update packages
	apt-get update
	apt-get full-upgrade --no-install-recommends
	#
	# Enable unattended upgrades
	dpkg-reconfigure --priority=low unattended-upgrades
	#
	# Force a reinstall of critical services and binaries, prioritizing new configs
	# Try with --force-confnew first, fallback to standard reinstall
	apt-get --no-install-recommends install -f --reinstall -o Dpkg::Options::="--force-confnew" $pkgs ||\
	apt-get --no-install-recommends install -f --reinstall $pkgs
	#
	systemctl restart auditd
	#
	# Regenerate SSH keys
	ssh-keygen -A && ssh-keygen -f '/root/.ssh/known_hosts' -R 'localhost'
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
## 3.2. Disable/Mask Insecure Services (Non-UFW)
echo "🚧: Disabling insecure services ($insecureServices)"
for service in $insecureServices; do decommission $service; done
echo '✅: Disabled and masked insecure services'
#
## 3.3. Package Removals
### 3.3.1. Uninstall insecure packages
if confirm "Remove insecure/legacy packages (e.g., telnetd, snmp, finger)" && echo "ℹ️: Review dependencies before proceeding. The following packages will be uninstalled:"; then 
	apt purge $insecPkgs
	apt autopurge
fi
#
### 3.3.2 Uninstall hacking packages
if confirm "Remove \"hacker tools\" from the system (i.e. johntheripper, aircrack-ng, etc.)"; then 
	dpkg --purge --force-depends $crackerPkgs
	apt autopurge
fi
#
### 3.3.3 Remove netcat and nc binaries manually
if confirm "Manually delete the netcat and nc binaries (to avoid breaking dependencies)"; then 
	rm /usr/bin/nc /usr/bin/netcat
fi





# ------------------------------------------------------------------------------
# --- 4. Forensics & System Auditing -------------------------------------------
# ------------------------------------------------------------------------------
# Provide a small note and pause for user to read
echo "
	ℹ️: Starting collection of forensics data...
	ℹ️: Review these reports thoroughly for signs of compromise.
"
pause
#
## 4.1. Scan for Malicious PAM Hooks
echo "Next up: PAM Hook Scan" && pause
echo '🚧: Scanning for possible PAM hooks (pam_exec.so usage)...'
grep -r "pam_exec.so" /etc/pam.d/ | tee "$logDir/possible-pam-hooks.txt"
#
## 4.2. Scan for Unexpected Media Files
echo "Next up: Media File Discovery" && pause
echo "🚧: Scanning for media files in home directories..."
find /home -xdev -type f -exec file --mime-type {} + | grep -iE 'audio/|video/' | tee "$logDir/media-files.txt"
#
## 4.4. Scans files for keywords indicative of exfiltration or malicious intent
echo "Next up: Shell Script Scan" && pause
echo "\
🚧: Discovering and analyzing plaintext files for suspicious keywords...
🛑: Scripts to review:\
"
if confirm "Use a quick scan? (Reduced false flags and accuracy, significantly increased speed)"; then
	find / -xdev -type f 2>/dev/null | xargs file | grep "\bscript\b" | tee "$logDir/suspect-scripts.txt"
else
	find / -xdev -type f 2>/dev/null -print0 | while IFS= read -rd "" filepath; do
		# Check if the file is ASCII text
		if file -b "$filepath" | grep -q "ASCII"; then
			echo "$filepath" | tee "$logDir/ASCII-files.txt"
			#
			# Check for suspicious keywords in the path OR the file content
			if [[ "$filepath" =~ $redFlagRegex ]] || grep -qE "$redFlagRegex" "$filepath" 2>/dev/null; then
				echo "$filepath" | tee "$logDir/suspect-scripts.txt"
			fi
		fi
	done
fi
#
## 4.5. Lynis System Audit
echo "Next up: Lynis Audit" && pause
echo "🚧: Running general system security audit with Lynis..."
lynis audit system | tee "$logDir/lynis-audit.txt"
#
## 4.6. ClamAV Malware Scan
echo "Next up: ClamAV Audit" && pause
echo "🚧: Auditing the system via ClamAV/Clamscan..."
freshclam
clamscan / -ior | tee "$logDir/clamscan-audit.txt"
#
## 4.7. Chkrootkit Rootkit Scan
echo "Next up: Chkrootkit Audit" && pause
echo '🚧: Auditing the system for rootkits via chkrootkit...'
chkrootkit / | tee "$logDir/chkrootkit-audit.txt"
## 4.8. Wordpress Scanning
if confirm "Does the webserver use Wordpress"; then
	### 4.8.1 Install Ruby and dev tools
	apt install ruby-full build-essential libcurl4-openssl-dev -y
	#
	### 4.8.2 Install WPScan as a system tool
	gem install wpscan
	#
	### 4.8.3 Remove building deps
	apt purge build-essential libcurl4-openssl-dev -y
	apt autoremove
	#
	### 4.8.4 Run the scan
	read -rp "What port is the server on? (defaults to 80 if none provided): " port && port=":$port"
	if [[ "$port" == ":" ]]; then
		port=":80"
		wpscan --url "http://127.0.0.1$port" --enumerate p | tee "$logdir/wordpress-vulns.txt"
	fi
fi





# ------------------------------------------------------------------------------
# --- 5. Kernel Hardening ------------------------------------------------------
# ------------------------------------------------------------------------------
if confirm "Apply hardened kernel configurations"; then
	## 5.1. Stage Configurations
	echo "🚧: Staging configurations to $sysctlConf"
	cp "./drop-in/kernel.conf" "$sysctlConf" && echo "✅: Staged settings to $sysctlConf"
	#
	## 5.2. Apply Configurations
	echo "🚧: Applying kernel parameters..."
	sysctl -p && echo "✅: System kernel parameters updated successfully."
fi





# ------------------------------------------------------------------------------
# --- 6. User and Authentication Management ------------------------------------
# ------------------------------------------------------------------------------
## 6.1. User Auditing
# Find users who are not 'root' and have UID >= 1000 OR a non-nologin/non-false shell
echo "ℹ️: Iterating through non-system users for auditing (delete, lock, group, password, shell)."
echo "🛑: Do *NOT* change the root user, or any legitimate administrator user's shell to rBash."
for user in $(getent passwd | awk -F: '(($7 !~ /nologin/) && ($7 !~ /false/) || ($3 >= 1000)) && ($1 != "root") {print $1}'); do
	# Clear Terminal
	clear
	#
	# User Deletion Check
	if confirm "Delete ($user)"; then 
		userdel -r "$user" && echo "✅: Deleted ($user)."
		continue
	fi
	#
	# User Lock Check
	if confirm "Lock ($user)"; then 
		usermod -L "$user" && echo "✅: Locked ($user)."
	fi
	#
	# User Groups Check
	groups "$user"
	if ! confirm "Are ($user)'s groups correct"; then
		echo 'ℹ️: Comma-separated only, no spaces (i.e. sudo,adm,docker).'
		read -rp "Enter ALL groups ($user) should have: " user_groups
		#
		# If no groups provided, exit group modification
		if [[ -z "$user_groups" ]]; then 
			continue
		fi
		#
		# Create groups if they already exist
		for group in ${user_groups//,/ }; do 
			groupadd "$group" 2>/dev/null
		done
		#
		# Apply changes to user
		usermod -G "$user_groups" "$user" &&\
		echo "✅: Successfully changed groups of ($user)."
	fi
	#
	# User Password Check
	if confirm "Change password for ($user) as an affirmation of security"; then 
		passwd "$user" && echo "✅: Changed password for ($user)."
	fi
	#
	# Restricted Bash (aka rbash/restricted shell) Check
	current_shell=$(getent passwd "$user" | cut -d: -f7)
	if [[ "$current_shell" != '/usr/bin/rbash' ]]; then
		if confirm "Do you want to restrict ($user) using rBash (Restricted Bash)?"; then 
			usermod -s '/usr/bin/rbash' "$user" && echo "✅: Changed the shell of ($user) to rbash."
		fi
	fi
done
#
## 6.2. Purge Crontabs
if confirm 'Delete crontabs for all users (to remove persistent malicious tasks)'; then 
	for user in $(getent passwd | awk -F: '{ print $1 }'); do 
		crontab -u "$user" -r 2>/dev/null
	done; 
	echo '✅: Removed all user crontabs.'
fi
#
## 6.3. Audit UID 0 Users
echo 'ℹ️: Checking for non-root users with UID 0.'
for root in $(getent passwd | awk -F: '($3 == 0 && $1 != "root" && $1 != "nobody") { print $1 }'); do
	if ! confirm "Should ($root) have UID 0 (aka root privileges)?"; then
		usermod -u "$tempUID" "$root" && (( tempUID-- ))
		echo "✅: Demoted user ($root) to UID $(($tempUID + 1))."
	fi
done
#
## 6.4. Root Lock Check
echo "
	🛑: You should *NOT* lock the root account unless you have another user with full administrative access!
	Displaying prompt in 3 seconds...
"
sleep 3
if confirm 'Lock root'; then
	sleep 1
	if confirm 'Are you sure'; then
		sleep 1
		if confirm 'Are you REALLY sure'; then
			usermod -L 'root' && echo '✅: Locked (root).'
		fi
	fi
fi
#
## 6.5. Enforce Password Quality Rules (PAM)
if confirm 'Would you like to enforce strong password quality rules?'; then
	### 6.5.1. Remove existing quality rules before applying new ones
	sed -i.~ "/pam_pwquality.so/d" "/etc/pam.d/common-password"
	#
	### 6.5.2. Apply minimum length (8) and history (3) rules
	cat ./echo-in/common-password | tee -a /etc/pam.d/common-password
	echo "✅: Activated password history and length rules."
	#
	### 6.5.3. Stage password complexity requirements in pwquality.conf
	cp ./echo-in/pwquality.conf /etc/security/pwquality.conf
	echo "🚧: Staged password complexity rules."
	#
	### 6.5.4. Activate complexity rules in PAM config by inserting pwquality before pam_unix.so
	sed -i.bak 's/^password\s+required\s+pam_unix.so/password	requisite	pam_pwquality.so	retry=3/' /etc/pam.d/common-password &&\
	echo "✅: Activated password complexity rules."
	#
	### 6.5.5. If password is empty for user, reject signin.
	sudo sed -i 's/nullok//g' /etc/pam.d/common-auth
	#
	### 6.5.6. Enforce strong password hashing
	if grep -Eq '^[[:space:]]*#?[[:space:]]*ENCRYPT_METHOD' "/etc/login.defs"; then
		# Replace any currently defined hashing method with SHA512
		sudo sed -i 's/^[[:space:]]*#\?[[:space:]]*ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/' "/etc/login.defs"
	else
		# Otherwise, append.
		echo "ENCRYPT_METHOD SHA512" | sudo tee -a "/etc/login.defs"
	fi
fi
#
## 6.6. Enforce Password Age Policies
if confirm "Enforce password age requirements (Min: 7 days, Max: 31 days)"; then
	### 6.6.1. Apply to non-system users (UID >= 1000)
	for user in $(getent passwd | awk -F: '$3 >= 1000 {print $1}'); do 
		chage -m 7 -M 31 "$user"
	done
	#
	### 6.6.2. Apply global defaults via login.defs
	cat ./echo-in/login.defs >> /etc/login.defs
	echo '✅: Enforced password aging policies for all users'
fi





# ------------------------------------------------------------------------------
# --- 7. Firewall (UFW) & Service Configuration --------------------------------
# ------------------------------------------------------------------------------
## 7.1. Default Rules
echo "Next up: Firewall & Service Configuration with secure defaults"
echo "ℹ️: Configuring UFW and Services..."
ufw enable
ufw default deny incoming
ufw default allow outgoing
echo '
✅: UFW enabled
Defaults:
	Incoming: Deny
	Outgoing: Allow'
#
## 7.2. Service-specific UFW Rules and Service Control
### 7.2.1. SSH
if confirm 'Does this machine use SSH? (Port 22)'; then
	ufw allow in ssh
else
	decommission ssh both
	decommission sshd both
fi
#
### 7.2.2. Web Server (HTTP/HTTPS)
if confirm 'Is this machine a web server or host an API of any sort? (Ports 80, 443, 8080)'; then
	ufw allow in http
	ufw allow in https
	ufw allow in 8080/tcp
	sysdpatch "apache2"
	mkdir /etc/apache2/conf-enabled
	cp ./echo-in/apache2.conf /etc/apache2/conf-enabled/99-security.conf
else
	decommission apache2
	decommission nginx
fi
#
### 7.2.3. FTP (VSFTPD)
if confirm 'Does this machine use VSFTPD (FTP)? (Ports 21, 20)'; then
	ufw allow 21/tcp
	ufw allow 20/tcp
	ufw allow 40000:40100/tcp
else
	decommission vsftpd 21/tcp both
	decommission vsftpd 20/tcp both
fi
#
### 7.2.4. Samba/SMB/NMB
if confirm 'Does this machine use Samba/SMB/NMB?'; then
	ufw allow in samba
else
	decommission smbd samba both
	decommission nmbd samba both
fi
#
## 7.2.5. Network Filesystem (NFS/RPCBIND)
if confirm 'Does this machine use Network Filesystem/nfs-server/rpcbind?'; then
	ufw allow in nfs
else
	decommission nfs-server nfs both
	decommission rpcbind nfs both
fi
#
### 7.2.6. Email Server (Postfix/Sendmail)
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
### 7.2.7. Rsync
if confirm 'Does this server legitimently use rsync to sync files to and from the network? (Port 873)'; then
	ufw allow in 873/tcp
else
	decommission rsyncd 873/tcp both
fi
#
### 7.2.8. Database (MySQL/MariaDB/PostgreSQL)
if confirm 'Does this server need MySQL/MariaDB/PostgreSQL?'; then
	sysdpatch "mysql"
	sysdpatch "mariadb"
	sysdpatch "postgresql"
	if confirm 'Should the database be open to other servers/machines?'; then
		ufw allow in 3306/tcp
		ufw allow in 5432/tcp
	fi
else
	decommission mysql 3306/tcp both
	decommission mariadb 3306/tcp both
	decommission postgresql 5432/tcp both
fi
#
### 7.2.9. Printing (Avahi/CUPS)
if confirm 'Will you be printing anything (avahi-daemon/cups) (Ports 631, 5353)'; then
	ufw allow in 631/tcp
	ufw allow in 5353/udp
else
	decommission cups 631/tcp both
	decommission avahi-daemon 5353/udp both
fi
#
### 7.2.10. Databases (NoSQL/Cache)
if confirm 'Does this server use NoSQL or Caching (Redis/MongoDB/Memcached)?'; then
    ufw allow in 6379/tcp # Redis
    ufw allow in 27017/tcp # MongoDB
else
    decommission redis-server 6379/tcp both
    decommission mongodb 27017/tcp both
    decommission memcached 11211 both
fi
#
### 7.2.11. Remote Desktop/GUI Management
if confirm 'Does this machine require Remote Desktop (VNC/RDP/Cockpit)?'; then
    ufw allow in 9090/tcp # Cockpit
    ufw allow in 3389/tcp # RDP
else
    decommission vncserver 5900/tcp both
    decommission cockpit 9090/tcp both
    decommission xrdp 3389/tcp both
fi
#
### 7.2.12. Time Sync (NTP)
if confirm 'Does this machine act as an NTP Server for others? (Port 123)'; then
    ufw allow in 123/udp
else
    # We keep the client, but aren't a server so stop requests from third-parties
    ufw deny in 123/udp
fi
#
### 7.2.13. Apply SystemD drop-ins for uncovered services
sysdpatch "cron"
sysdpatch "mosquitto"
sysdpatch "systemd-udevd"
#
### 7.2.14. Restart SystemD daemon to apply new drop-in configurations
systemctl daemon-reload
systemctl restart apache2 cron mysql mariadb postgresql mosquitto systemd-udevd
#
### 7.2.15. Show & Print Final Ruleset
ufw list verbose | tee "$logDir/firewall-ruleset.txt"





# ------------------------------------------------------------------------------
# --- 9. Filesystem Permission Fix ---------------------------------------------
# ------------------------------------------------------------------------------
## 9.1. Add Sticky Bit to world-writable directories
find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} + 2>/dev/null
#
## 9.2. Deorphan files (for files with an invalid owner user, change owner to root)
find / -xdev \( -nouser -o -nogroup \) -exec chown -h root:root {} +
#
## 9.3. Remove broken symlinks
find / -xtype l -exec rm {} +
#
## 9.4. Log world-writable files
find / -xdev -type f -perm -o+w -not -path "/tmp/*" 2>/dev/null > $logDir/world-writable-files.txt
#
## 9.5. Log world-readable files
find / -xdev -type f -perm -o+r -not -path "/tmp/*" 2>/dev/null > $logDir/world-readable-files.txt
#
## 9.6. Password file permission remediation
sudo chmod 644 /etc/passwd
sudo chmod 600 /etc/shadow
sudo chown root:root /etc/passwd /etc/shadow





# ------------------------------------------------------------------------------
# --- 10. Lockout policies ---------------------------------------------
# ------------------------------------------------------------------------------
## 10.1. Lock out an account temporarily with 3 consecutive bad passwords
if confirm "Enable account lockout policies"; then
	cp ./drop-in/faillock /usr/share/pam-configs/faillock
	cp ./drop-in/faillock_reset /usr/share/pam-configs/faillock_reset
	cp ./drop-in/faillock_notify tee /usr/share/pam-configs/faillock_notify
	pam-auth-update --package
fi
## 10.2. Disable guest log on with lightdm
sudo sed -i 's/^#\?allow-guest.*/allow-guest=false/' /etc/lightdm/lightdm.conf 2>/dev/null
#
## 10.3. Disable automatic log on with lightdm
sudo sed -i 's/^#\?AutomaticLogin.*/AutomaticLogin=false/' /etc/lightdm/lightdm.conf 2>/dev/null







# ------------------------------------------------------------------------------
# --- 11. Final Cleanup & Exit -------------------------------------------------
# ------------------------------------------------------------------------------
## 11.1. Restore File Restrictions (if they were removed)
if confirm 'Restore the original immutable and append-only file restrictions'; then
	if [[ -s './logs/immutable-files.txt' ]]; then
		for file in $(cat "./logs/immutable-files.txt"); do chattr +i "$file"; done
		echo '✅: Restored immutable attributes.'
	fi
	if [[ -s './logs/append-only-files.txt' ]]; then
		for file in $(cat "./logs/append-only-files.txt"); do chattr +a "$file"; done
		echo '✅: Restored append-only attributes.'
	fi
fi
#
## 11.2. Exit Logging
exit 0
#
## 11.3. Cleanup Screen Log
cat "$logDir/screenlog.txt" | col -b > "$logDir/screenlog_readable.txt"
#
## 11.4. Print Final Notes
clear
echo "$exitSummary"
exit 0