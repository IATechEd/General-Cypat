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
		[ -e "$file" ] && mv "$file" "$file~"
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

		Reinstall/install ${pkgs[*]} and update all native binaries, flatpaks and snaps
	"; then
	#
	# Remove old configurations
	rm -rf /etc/ssh /etc/ufw /etc/rsyslog.d /etc/rsyslog.conf
	#
	# Update all packages
	apt-get update && apt-get full-upgrade --no-install-recommends -y
	#
	# Enable unattended upgrades
	dpkg-reconfigure --priority=low unattended-upgrades
	#
	# Force a reinstall of specified binaries, prioritizing new configurations
	secInstall "${pkgs[@]}"
	#
	# Start auditd logging
	systemctl restart auditd
	#
	# Create empty/default configuration files for binaries
	for fullFilePath in "${placeholderConfigFiles[@]}"; do
		touch "$fullFilePath" && echo "✅: Created empty ($fullFilePath)."
	done
	#
	# Update flatpaks and snap packages respectively
	flatpak update -y && echo "✅: Updated flatpaks"
	snap refresh -y && echo "✅: Updated snaps"
fi
#
# Uninstall hacking packages
if confirm "Remove \"hacker tools\" from the system (i.e. johntheripper, aircrack-ng, etc.)"; then 
	dpkg --purge --force-depends "${reconPkgs[@]}"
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
	#
	# Stage Configurations
	echo "🚧: Staging configurations to /etc/sysctl.d/99-security.conf"
	install -m 0640 -o root -g root \
		-D ./general-confs/kernel.conf /etc/sysctl.d/99-security.conf &&\
		echo "✅: Staged settings to /etc/sysctl.d/99-security.conf"
	#
	# Apply Configurations
	echo "🚧: Applying kernel parameters..."
	sysctl -p /etc/sysctl.d/99-security.conf && sysctl --system && echo "✅: System kernel parameters updated successfully."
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
		[ "$user" == "$(logname)" ] && continue
		#
		# Check if user is authorized or an admin
		found=false
		for authUser in "${authorizedUsers[@]}" "${admins[@]}"; do
			[ "$user" == "$authUser" ] && found=true && break
		done
		#
		# Delete unauthorized users
		if [ "$found" == false ]; then
			userdel -r "$user" && echo "✅: Deleted unauthorized user ($user)"
			continue
		fi
		#
		# Remove admin groups from non-admin authorized users
		isAdmin=false
		for admin in "${admins[@]}"; do
			[ "$user" == "$admin" ] && isAdmin=true && break
		done
		#
		# Cleanly iterate through adminGroups to remove user
		if [ "$isAdmin" == false ]; then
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
	for rootGroup in $(getent group | awk -F: '($3 == 0 && $1 != "root") { print $1 }'); do
		groupmod -g "$tempID" "$rootGroup" && echo "✅: Demoted group ($rootGroup) from UID 0 to UID $tempID."
		(( tempID-- ))
	done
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
	install -m 0640 -o root -g root -D ./general-confs/pwquality.conf /etc/security/pwquality.conf
	#
	# Backup and replace any existing password quality configuration and install ours
	stat /usr/share/pam-configs/pwquality && mv /usr/share/pam-configs/pwquality{,.disabled}
	install -m 0640 -o root -g root -D ./general-confs/pwquality /usr/share/pam-configs/pwquality
	#
	# Reject login requests for users with no password
	sed -i~ "s/\s*nullok//g" /usr/share/pam-configs/unix &&\
	echo "
		✅: Backed up the original configuration to its \"~\" counterpart at (/usr/share/pam-configs/unix~)
		✅: Removed all nullok lines from (/usr/share/pam-configs/unix)
	"
	#
	# Enforce Password Age Policies (Applies exclusively to non-system users (UID >= 1000))
	for user in $(getent passwd | awk -F: '$3 >= 1000 { print $1 }'); do 
		# Skip user if user is the user running the script
		[ "$user" == "$(logname)" ] && continue
		#
		# Apply the password age restrictions to the user
		chage -m 7 -M 90 -W 14 "$user" && echo "✅: Changed age restrictions for password for user ($user)"
	done
	#
	# Apply global defaults via login.defs
	for entry in "${loginDefConfigs[@]}"; do
		safeAdd "$entry" /etc/login.defs
	done
	#
	# Move any password hashes from the passwd file to the shadow file to protect password hashes
	pwconv
	#
	# Check users with duplicate usernames and ask if they should be removed
	pwck -r
	#
	# Update PAM configurations
	pam-auth-update --force --package
fi





#
# Default Firewall Rules (UFW)
#
# Default Rules
echo "
	Help Pages:
	https://help.ubuntu.com/community/UFW

	Next up - Default Firewall Rules (UFW)
" && pause
if ufw enable --force && ufw default deny incoming && ufw default allow outgoing; then
	echo "
		✅: Configured default UFW rules
		>	Incoming ➡️🖳: ❌
		>	Outgoing ⬅️🖳: ✅
	"
else
	echo "❌: Something went wrong while configuring the firewall."
fi
	





#
# Service Management
#
echo "
	Help Pages:
	https://serverfault.com/questions/840999

	Next up - Service Management
" && pause
#
# Disable/mask insecure services
echo "🚧: Disabling insecure services (${insecServices[*]})"
for service in "${insecServices[@]}"; do
	decommission "$service" || echo "❌: Couldn't disable/mask ($service)."
done
#
# Uninstall insecure packages
if confirm "Remove insecure/legacy packages (e.g., telnetd, snmp, finger)"; then
	apt-get remove --purge -y "${insecPkgs[@]}" 2>/dev/null
	apt-get autoremove
fi
#
# Audit SystemD service units
# Ask for services which are to be removed
removedServices=$(checklist "Choose services to REMOVE" "checklist" "${services[@]}")
for service in "${services[@]}"; do
	# Mark any service that was selected to be removed, to be removed.
	isDel=
	for keptService in $removedServices; do
		[ "$service" == "$keptService" ] && isDel=true && break
	done
	#
	# If service was marked to be removed, uninstall if possible; if not, fallback to disable and masking.
	if [ "$isDel" = "true" ]; then
		unitFilePath=$(systemctl show -p FragmentPath --value "$service")
		if [ -f "$unitFilePath" ]; then
			servicePkg=$(dpkg -S "$unitFilePath" | cut -d: -f1)
			apt-get remove --purge -y "$servicePkg" || decommission "$service"
		fi
	else
		# If not removed/disabled, run some small patches on it if patches for service exists.
		case "$service" in
			ssh*)
				# Regenerate SSH keys
				ssh-keygen -A && ssh-keygen -f /root/.ssh/known_hosts -R localhost
			;;
			mysql*)
				sysdpatch mysql
			;;
			mariadb*)
				sysdpatch mariadb
			;;
			postgresql*)
				sysdpatch postgresql
			;;
			apache2)
				sysdpatch "apache2"
				mkdir /etc/apache2/conf-enabled
				install -m 0640 -o root -g root \
					-D ./general-confs/apache2.conf /etc/apache2/conf-enabled/99-security.conf
			;;
		esac
	fi
done
#
# Apply SystemD drop-ins for misc. services
sysdpatch cron
sysdpatch mosquitto
sysdpatch systemd-udevd
#
# Reload SystemD
systemctl daemon-reload





#
# Filesystem & Permission Tweaks
#
# Add Sticky Bit to world-writable directories
find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} +
#
# For files with an invalid owning user/group, change the owning user/group to root
find / -xdev \( -nouser -o -nogroup \) -exec chown -h root:root {} +
#
# Remove broken symlinks
find / -xdev -xtype l -exec rm {} +
#
# Password file permission remediation
chown root:root /etc/passwd /etc/group /etc/sudoers
chown root:shadow /etc/shadow /etc/gshadow
if grep -q "^shadow:" /etc/group; then
	chown root:shadow /etc/shadow /etc/gshadow
	chmod 640 /etc/shadow /etc/gshadow
else
	chown root:root /etc/shadow /etc/gshadow
	chmod 600 /etc/shadow /etc/gshadow
fi
chmod 644 /etc/passwd /etc/group
chmod 440 /etc/sudoers
#
# Ensure only root can read the bootloader config
chown root:root /boot/grub/grub.cfg || chown root:root /boot/grub2/grub.cfg
chmod 700 /boot
chmod 600 /boot/grub/grub.cfg || chmod 600 /boot/grub2/grub.cfg
chmod o-rx /boot
#
# Secure cron tabs and directories
chown root:root /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d /etc/cron.allow /etc/at.allow
chmod 600 /etc/crontab
chmod 700 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
#
# Prevent non-root users from viewing kernel symbol maps
chmod 600 /boot/System.map-*
#
# Secure sudoers configuration
chown -R root:root /etc/sudoers.d
chmod 750 /etc/sudoers.d
chmod 440 /etc/sudoers.d/*
#
# Secure SSH configurations
chown -R root:root /etc/ssh /etc/ssh/sshd_config  /etc/ssh/sshd_config.d
chmod 700 /etc/ssh /etc/ssh/sshd_config.d
chmod 600 /etc/ssh/*_key /etc/ssh/sshd_config /etc/cron.allow /etc/at.allow /etc/ssh/sshd_config.d/*.conf
chmod 644 /etc/ssh/*.pub
#
# Secure MOTD/banners are secured
chown root:root /etc/issue /etc/issue.net /etc/motd
chmod 644 /etc/issue /etc/issue.net /etc/motd
#
# Ensure log files are secured
chown root:root /var/log
chmod 750 /var/log
#
# Secure rsyslog or syslog-ng configs
chown root:root /etc/rsyslog.conf /etc/rsyslog.d/* 2>/dev/null
chmod 640 /etc/rsyslog.conf /etc/rsyslog.d/* 2>/dev/null
#
# Secure Auditd logs and configs
chown root:root /etc/audit/audit.rules /etc/audit/auditd.conf
chmod 640 /etc/audit/audit.rules /etc/audit/auditd.conf
#
# Restrict dmesg access
chmod 700 /bin/dmesg || chmod 700 /usr/bin/dmesg
#
# Secure existing home directories (non-recursive to avoid breaking apps)
chmod 700 /home/*
#
# Secure global shell profiles
chown root:root /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*
chmod 644 /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*
#
# Ensure sticky-bit on world-writable dirs
chmod +t /tmp /var/tmp /dev/shm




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
	install -m 0640 -o root -g root \
		-D ./general-confs/faillock /usr/share/pam-configs/faillock
	install -m 0640 -o root -g root \
		-D ./general-confs/faillock_reset /usr/share/pam-configs/faillock_reset
	install -m 0640 -o root -g root \
		-D ./general-confs/faillock_notify /usr/share/pam-configs/faillock_notify
	pam-auth-update --package
	# Disable guest log on with lightdm
	sed -Ei "s/^# allow-guest.*/allow-guest=false/" /etc/lightdm/lightdm.conf
	#
	# Disable automatic log on with lightdm
	sed -Ei "s/^# AutomaticLogin.*/AutomaticLogin=false/" /etc/lightdm/lightdm.conf
fi







#
# Exit
#
# Clear terminal, print summary, and exit with code 0.
clear
echo "$exitSummary"
exit 0