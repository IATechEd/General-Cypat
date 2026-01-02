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
# Shell Sweep
#
# Clear potentially compromised autoruns from shell startup
clear
if confirm "Disable your user-specific & global bashrc files"; then
	mv /etc/bash.bashrc{,~}
	mv ~/.bashrc{,~}
	mv /etc/zsh/zshrc{,~}
	mv ~/.zshrc{,~}
	echo "✅: Disabled global & user-specific bashrc files"
fi





#
# Assistive Binary Installation & 
#
# Update and Force Reinstall Critical Packages
clear
if confirm "Reinstall/install $pkgs and update all native binaries, flatpaks and snaps"; then
	echo "
		Next up: Package Repair & Cleanup
		ℹ️: Note: services like Wi-Fi, firewalls, logging, etc. may be out-of-order during this
	"
	#
	rm -rf /etc/ssh /etc/ufw /etc/rsyslog.d /etc/rsyslog.conf # Remove old configurations
	apt-get update && apt-get full-upgrade --no-install-recommends -y # Update packages
	dpkg-reconfigure --priority=low unattended-upgrades # Enable unattended upgrades
	secInstall $pkgs # Force a reinstall of specified binaries, prioritizing new configurations
	systemctl restart auditd # Start auditd logging
	ssh-keygen -A && ssh-keygen -f /root/.ssh/known_hosts -R localhost # Regenerate SSH keys
	#
	# Create empty/default configuration files for binaries
	for fullFilePath in $placeholderConfigFiles; do
		touch $fullFilePath && echo "✅: Created empty ($fullFilePath)"
	done
	#
	flatpak update -y && echo "✅: Updated flatpaks" # Update flatpaks
	snap refresh -y && echo "✅: Updated snaps" # Update snap packages
fi
#
# Disable/Mask Insecure Services (Non-UFW)
echo "🚧: Disabling insecure services ($insecureServices)"
for service in $insecureServices; do
	decommission $service
done
echo '✅: Disabled and masked insecure services'
#
# Package Removals
# Uninstall insecure packages
if confirm "Remove insecure/legacy packages (e.g., telnetd, snmp, finger)" && echo "ℹ️: Review dependencies before proceeding. The following packages will be uninstalled:"; then 
	apt-get purge -y $insecPkgs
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
	rm -f /usr/bin/nc /usr/bin/netcat
fi





#
# Kernel Hardening
#
clear
if confirm "Apply hardened kernel configurations via sysctl"; then
	# Stage Configurations
	echo "🚧: Staging configurations to $sysctlConf"
	cp "./general-confs/kernel.conf" "$sysctlConf" && echo "✅: Staged settings to $sysctlConf"
	#
	# Apply Configurations
	echo "🚧: Applying kernel parameters..."
	sysctl -p "$sysctlConf"
	sysctl --system
	echo "✅: System kernel parameters updated successfully."
fi





#
# User & Groups Audit
#
if confirm "Configure user & authentication management"; then
	# Get authorized users and administrator users
	echo ":information_source:: Comma-seperated entries only (i.e. \"john,jane,chris,lord_farquaad,hi123\")"
	read -rp "Who is allowed on the system? (Include admins): " authorizedUsers
	read -rp "Who are the admins?: " admins
	read -rp "What are the groups exclusive to admins?: " adminGroups
	#
	# Parse provided user input
	IFS=, read -rA authorizedUsers <<< "$authorizedUsers"
	IFS=, read -rA admins <<< "$admins"
	IFS=, read -rA adminGroups <<< "$adminGroups"
	#
	# Audit users & their groups
	clear
	for user in $realUsers; do
		found=false
		if [[ "$user" == "$(logname)" ]]; then continue; fi # Skip user if user is the user running the script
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
		done
	fi
	#
	# Audit UID 0 Users
	clear
	echo "🚧: Checking for non-root users with UID 0..."
	for root in $(getent passwd | awk -F: '($3 == 0 && $1 != "root" && $1 != "nobody") { print $1 }'); do
		if ! confirm "Should ($root) have UID 0 (aka root privileges)?"; then
			usermod -u "$tempUID" "$root" && echo "✅: Demoted user ($root) to UID $(($tempUID + 1))." && (( tempUID-- ))
		fi
	done
fi




#
# PAM & Password Quality/Age
#
if confirm "Configure PAM and password quality/age policies to secure defaults"; then
	# Enforce Password Quality Rules (PAM)
	# Install pwquality policy
	clear
	install -m 0644 ./general-confs/pwquality.conf /etc/security/pwquality.conf
	echo "✅: Installed pwquality.conf"
	#
	# Backup and replace common-password with our hardened version
	cp -p /etc/pam.d/common-password "/etc/pam.d/common-password~"
	install -m 0644 ./general-confs/common-password /etc/pam.d/common-password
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
	#
	# Enforce Password Age Policies
	# Apply to non-system users (UID >= 1000)
	for user in $(getent passwd | awk -F: '$3 >= 1000 {print $1}'); do 
		if [[ "$user" == "$(logname)" ]]; then continue; fi # Skip user if user is the user running the script
		chage -m 7 -M 90 -W 14 "$user" && echo "✅: Changed age restrictions for password for user $(user)"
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
#
# Service-specific configuration
# SSH
if confirm "Does this machine use SSH?"; then
	read -rp "What port does SSH listen on?: " port
	ufw allow in "$port"
else
	decommission ssh
	decommission sshd
fi
#
# Web Server (HTTP/HTTPS)
if confirm "Is this machine a web server or host an API of any sort? (Ports 80, 443, 8080)"; then
	ufw allow in 80/tcp
	ufw allow in 443/tcp
	ufw allow in 8080/tcp
	sysdpatch "apache2"
	mkdir /etc/apache2/conf-enabled
	cp ./general-confs/apache2.conf /etc/apache2/conf-enabled/99-security.conf
else
	decommission apache2
	decommission nginx
fi
#
# FTP (VSFTPD)
if confirm "Does this machine use VSFTPD (FTP)? (Ports 21, 20, 40000-40100)"; then
	ufw allow in 20:21/tcp
	ufw allow in 40000:40100/tcp
else
	decommission vsftpd
fi
#
# Samba/SMB/NMB
if confirm "Does this machine use Samba/SMB/NMB?"; then
	ufw allow in 445/tcp
else
	decommission smbd
	decommission nmbd
fi
#
# Network Filesystem (NFS/RPCBIND)
if confirm "Does this machine use Network Filesystem/nfs-server/rpcbind?"; then
	ufw allow in 2049/tcp
else
	decommission nfs-server
	decommission rpcbind
fi
#
# Email Server (Postfix/Sendmail)
if confirm "Does this server send and host emails? (postfix/sendmail) (Ports 25, 587)"; then
	ufw allow in 25/tcp
	ufw allow in 587/tcp
else
	decommission postfix
	decommission sendmail
fi
#
# Rsync
if confirm "Does this server legitimently use rsync to sync files to and from the network? (Port 873)"; then
	ufw allow in 873/tcp
else
	decommission rsyncd
fi
#
# Database (MySQL/MariaDB/PostgreSQL)
if confirm "Does this server need MySQL/MariaDB/PostgreSQL?"; then
	sysdpatch mysql
	sysdpatch mariadb
	sysdpatch postgresql
	if confirm "Should the database be open to other servers/machines?"; then
		ufw allow in 3306,5432/tcp
	fi
else
	decommission mysql
	decommission mariadb
	decommission postgresql
fi
#
# Printing (Avahi/CUPS)
if ! confirm "Will you be printing anything (avahi-daemon/cups) (Ports 631, 5353)"; then
	decommission cups
	decommission avahi-daemon
fi
#
# Databases (NoSQL/Cache)
if confirm "Does this server use NoSQL or Caching (Redis/MongoDB/Memcached)?"; then
	ufw allow in 6379/tcp # Redis
	ufw allow in 27017/tcp # MongoDB
else
	decommission redis-server
	decommission mongodb
	decommission memcached
fi
#
# Remote Desktop/GUI Management
if confirm "Does this machine require Remote Desktop (VNC/RDP/Cockpit)?"; then
	ufw allow in 9090/tcp # Cockpit
	ufw allow in 3389/tcp # RDP
else
	decommission vncserver
	decommission cockpit
	decommission xrdp
fi
#
# Time Sync (NTP)
# Keep the client, but we aren't a server so stop requests from third-parties
if confirm "Does this machine act as an NTP Server for others? (Port 123)"; then
	ufw allow in 123/udp
fi
#
# Apply SystemD drop-ins for misc services
sysdpatch cron
sysdpatch mosquitto
sysdpatch systemd-udevd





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
echo "ℹ️: Enabling account lockout policies"
cp ./general-confs/faillock /usr/share/pam-configs/faillock
cp ./general-confs/faillock_reset /usr/share/pam-configs/faillock_reset
cp ./general-confs/faillock_notify /usr/share/pam-configs/faillock_notify
pam-auth-update --package
# Disable guest log on with lightdm
sed -i 's/^# allow-guest.*/allow-guest=false/' /etc/lightdm/lightdm.conf 2>/dev/null
#
# Disable automatic log on with lightdm
sed -i 's/^# AutomaticLogin.*/AutomaticLogin=false/' /etc/lightdm/lightdm.conf 2>/dev/null







#
# Exit
#
# Print Final Notes
clear
echo "$exitSummary"
exit 0