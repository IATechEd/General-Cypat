#!/bin/bash
# You'll notice commands used here that don't exist;
# Check ./dealias.sh for custom commands




#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
"source" ./dealias.sh
#
# Source important environment variables
source ./vars.sh
#
# Verify permissions & Shell type
envCheck





#
# Shell Sweep
#
# Clear potentially compromised autoruns from shell startup
clear
if confirm "
		Help Pages:
		https://superuser.com/questions/144339/vimrc-screenrc-bashrc-kshrc-etc-what-does-the-rc-mean

		Disable your user-specific & global bash/zsh rc files
	"; then

	for file in /etc/bash.bashrc ~/.bashrc /etc/zsh/zshrc ~/.zshrc; do
		if [[ -e "$file" ]]; then
			cp -p "$file" "$logDir/$file~"
			rm "$file"
		fi
	done
	echo "✅: Disabled global & user-specific bashrc files"
fi





#
# Assistive Binary Installation & Critical Package Integrity Confirmation
#
# Update and Force Reinstall Critical Packages
clear
if confirm "
		Help Pages:
		https://www.reddit.com/r/debian/comments/ok13mj/comment/h552i6a/
		https://docs.flatpak.org/en/latest/introduction.html
		https://en.wikipedia.org/wiki/Snap_(software)

		Reinstall/install $pkgs and update all native binaries, flatpaks and snaps
	"; then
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
echo "✅: Disabled and masked insecure services"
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
if confirm "
		Help Pages:
		https://www.tecmint.com/sysctl-command-examples/

		Apply hardened kernel configurations via sysctl
	"; then
	# Stage Configurations
	echo "🚧: Staging configurations to $sysctlConfig"
	cp "./general-confs/kernel.conf" "$sysctlConfig" && echo "✅: Staged settings to $sysctlConfig"
	#
	# Apply Configurations
	echo "🚧: Applying kernel parameters..."
	sysctl -p "$sysctlConfig" && sysctl --system && echo "✅: System kernel parameters updated successfully."
fi





#
# User & Group Auditing
#
if confirm "Configure user & authentication management"; then
    # Get authorized users and administrator users
    echo "ℹ️: Comma-seperated entries only (i.e. \"john,jane,chris,lord_farquaad,hi123\")"
    read -rp "Who is allowed on the system? (Include admins): " authorizedUsers
    read -rp "Who are the admins?: " admins
    read -rp "What are the groups exclusive to admins?: " adminGroups
	#
    # Parse provided user input into arrays
    IFS=, read -rA authorizedUsers <<< "$authorizedUsers"
    IFS=, read -rA admins <<< "$admins"
    IFS=, read -rA adminGroups <<< "$adminGroups"
	#
    # Audit users & their groups
    clear
    for user in $(getent passwd | awk -F: '($3 >= 1000) && ($1 != "root") && ($7 !~ /(nologin|false)$/) { print $1 }'); do
        # Skip user if user is the user running the script
        [[ "$user" == "$(logname)" ]] && continue
		#
        # Check if user is authorized or an admin
        found=false
        for authUser in "${authorizedUsers[@]}" "${admins[@]}"; do
            [[ "$user" == "$authUser" ]] && found=true && break
        done
		#
        # Delete unauthorized users
        if [[ "$found" == false ]]; then
            echo "🚧: Deleting unauthorized user ($user)"
            userdel -r "$user" && echo "✅: Deleted unauthorized user ($user)"
            continue
        fi
		#
        # Remove admin groups from non-admin authorized users
        isAdmin=false
        for admin in "${admins[@]}"; do
            [[ "$user" == "$admin" ]] && isAdmin=true && break
        done
		#
		# Cleanly iterate through adminGroups to remove user
        if [[ "$isAdmin" == false ]]; then
            echo "🚧: Removing administrator groups from ($user)"
            for group in "${adminGroups[@]}"; do
                gpasswd -d "$user" "$group" && echo "✅: Removed group ($group) from non-admin user ($user)"
            done
        fi
    done
	#
    # Purge Crontabs
    clear
    if confirm "Delete crontabs for all users (to remove persistent backdoors)"; then
        for user in $(getent passwd | cut -d: -f1); do
            crontab -ru "$user" 2>/dev/null && echo "✅: Removed crontab for user ($user)"
        done
    fi
	#
    # Demote users found with UID 0 that isn't root
    clear
    for rootAccount in $(getent passwd | awk -F: '($3 == 0 && $1 != "root") { print $1 }'); do
        if ! confirm "Should ($rootAccount) have UID 0 (aka root privileges)?"; then
            usermod -u "$tempID" "$rootAccount" && echo "✅: Demoted user ($rootAccount) from UID 0 to UID $tempID."
            (( tempID-- ))
        fi
    done
	#
	# Demote groups with GID 0 that aren't named root
	clear
	for rootGroup in $(getent groups | awk -F: '($3 == 0 && $1 != "root") { print $1 }'); do
		groupmod -g "$tempID" "$rootGroup"
		(( tempID-- ))
	done
	#
	# 
fi





#
# PAM, Password Quality & Password Security
#
if confirm "
		Help Pages:
		https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/managing_smart_cards/pam_configuration_files

		Configure PAM and password quality/age policies to secure defaults
	"; then
	# Install pwquality policy
	clear
	cp -p /etc/security/pwquality.conf /etc/security/pwquality.conf~ &&\
	install -m 0644 ./general-confs/pwquality.conf /etc/security/pwquality.conf
	echo "✅: Backed up the original configuration to its \"~\" counterpart at (/etc/security/pwquality.conf~)"
	#
	# Backup and replace common-password with our hardened version
	# cp -p /etc/pam.d/common-password "/etc/pam.d/common-password~" &&\
	# install -m 0644 ./general-confs/common-password /etc/pam.d/common-password &&\
	# echo "✅: Backed up the original configuration to its \"~\" counterpart at (/etc/pam.d/common-password~)"
	#
	# Reject login requests for users with no password
	sed -i~ "s/ nullok//g" /usr/share/pam-configs/unix &&\
	echo "
		✅: Backed up the original configuration to its \"~\" counterpart at (/usr/share/pam-configs/unix~)
		✅: Removed all nullok lines from (/usr/share/pam-configs/unix)
	"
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
	for user in $(getent passwd | awk -F: '$3 >= 1000 { print $1 }'); do 
		if [[ "$user" == "$(logname)" ]]; then continue; fi # Skip user if user is the user running the script
		chage -m 7 -M 90 -W 14 "$user" && echo "✅: Changed age restrictions for password for user $(user)"
	done
	#
	# Apply global defaults via login.defs
	# Safely set configurations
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
	#
	# Move any password hashes from the passwd file to the shadow file to protect password hashes
	pwconv
	#
	# Update PAM configurations
	pam-auth-update --force --package
fi





#
# Firewall (UFW) & Service Configuration
#
# Default Rules
echo "
	Help Pages:
	Firewall - https://help.ubuntu.com/community/UFW
	SystemD unit overrides - https://serverfault.com/questions/840999

	Next up: Firewall (UFW) & Service Configuration
" && pause
echo "🚧: Configuring default UFW rules and services..."
ufw enable --force
ufw default deny incoming
ufw default allow outgoing
#
# Service-specific configuration
# SSH
if confirm "Does this machine use SSH?"; then
	secInstall ssh
	ssh-keygen -A && ssh-keygen -f /root/.ssh/known_hosts -R localhost # Regenerate SSH keys
else
	decommission ssh
	decommission sshd
fi
#
# Web Server (HTTP/HTTPS)
if confirm "Is this machine a web server or host an API of any sort?"; then
	secInstall nginx apache2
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
	secInstall vsftpd
else
	decommission vsftpd
fi
#
# Samba/SMB/NMB
if confirm "Does this machine use Samba/SMB/NMB?"; then
	secInstall smbd
else
	decommission smbd
	decommission nmbd
fi
#
# Network Filesystem (NFS/RPCBIND)
if confirm "Does this machine use Network Filesystem/nfs-server/rpcbind?"; then
	secInstall nfs-server
else
	decommission nfs-server
	decommission rpcbind
fi
#
# Email Server (Postfix/Sendmail)
if confirm "Does this server send and host emails? (postfix/sendmail) (Ports 25, 587)"; then
	secInstall postfix
else
	decommission postfix
	decommission sendmail
fi
#
# Rsync
if ! confirm "Does this server legitimently use rsync to sync files to and from the network? (Port 873)"; then
	decommission rsyncd
fi
#
# Database (MySQL/MariaDB/PostgreSQL)
if confirm "Does this server need MySQL/MariaDB/PostgreSQL?"; then
	echo "
		1) MySQL
		2) MariaDB
		3) PostgreSQL
	"
	read -rp "Which one(s)?" dbChoice
	case "$dbChoice" in
		1)
			echo "ℹ️: Selected (MySQL)..."
			secInstall mysql
			sysdpatch mysql;;
		2)
			echo "ℹ️: Selected (MariaDB)..."
			secInstall mariadb
			sysdpatch mariadb;;
		3)
			echo "ℹ️: Selected (PostgreSQL)..."
			secInstall postgresql
			sysdpatch postgresql;;
		*) echo "❌: Answer not valid, exiting database hardening..."
	esac
else
	decommission mysql
	decommission mariadb
	decommission postgresql
fi
systemctl daemon-reload
#
# Printing (Avahi/CUPS)
if ! confirm "Will you be printing anything (avahi-daemon/cups) (Ports 631, 5353)"; then
	decommission cups
	decommission avahi-daemon
fi
#
# Databases (NoSQL/Cache)
if ! confirm "Does this server use NoSQL or Caching (Redis/MongoDB/Memcached)?"; then
	decommission redis-server
	decommission mongodb
	decommission memcached
fi
#
# Remote Desktop/GUI Management
if ! confirm "Does this machine require Remote Desktop (VNC/RDP/Cockpit)?"; then
	decommission vncserver
	decommission cockpit
	decommission xrdp
fi
#
# Apply SystemD drop-ins for misc services
sysdpatch cron
sysdpatch mosquitto
sysdpatch systemd-udevd





#
# Filesystem and Permission Tweaks
#
# Add Sticky Bit to world-writable directories
find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} +
#
# Deorphan files (for files with an invalid owner user, change owner to root)
find / -xdev \( -nouser -o -nogroup \) -exec chown -h root:root {} +
#
# Remove broken symlinks
find / -xdev -xtype l -exec rm {} +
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
# Lockout Policies
#
# Lock out an account temporarily with 3 consecutive bad passwords
clear
if confirm "
		Help Pages:
		https://linux.die.net/man/8/faillock

		Enable account lockout policies via faillock
	"; then
	echo "🚧: Enabling account lockout policies"
	cp ./general-confs/faillock /usr/share/pam-configs/faillock
	cp ./general-confs/faillock_reset /usr/share/pam-configs/faillock_reset
	cp ./general-confs/faillock_notify /usr/share/pam-configs/faillock_notify
	pam-auth-update --package
	# Disable guest log on with lightdm
	sed -i "s/^# allow-guest.*/allow-guest=false/" /etc/lightdm/lightdm.conf 2>/dev/null
	#
	# Disable automatic log on with lightdm
	sed -i "s/^# AutomaticLogin.*/AutomaticLogin=false/" /etc/lightdm/lightdm.conf 2>/dev/null
fi







#
# Exit
#
# Print Final Notes
clear
echo "$exitSummary"
exit 0