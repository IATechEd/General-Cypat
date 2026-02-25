#!/usr/bin/env -iS /usr/bin/bash --noprofile --norc
#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
. .allrc
#
# Source variables and functions exclusive to this general script
. .generalrc





#
# APT Repository Reset
#
if confirm "Would you like to factory reset the APT repositories?"; then
	chainer\
		"mv /etc/apt/sources.list /etc/apt/sources.list~"\
		"mv /etc/apt/sources.list.d /etc/apt/sources.list.d~ || true"\
		"mkdir -p /etc/apt/sources.list.d"
	case $distro in
		ubuntu)
			sed "s/__CODENAME__/$codename/g" "$repository_template_dir/ubuntu.list" > /etc/apt/sources.list
		;;
		linuxmint)
			sed -e "s/__CODENAME__/$codename/g" -e "s/__UBUNTU_BASE__/$ubuntuBase/g" "$repository_template_dir/mint.list" > /etc/apt/sources.list
		;;
		kali)
			echo "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list
		;;
		debian|*)
			[ \"$distro\" != \"debian\" ] && echo "Unknown distro ($distro), defaulting to Debian templates."
			sed "s/__CODENAME__/$codename/g" "$repository_template_dir/debian.list" > /etc/apt/sources.list
		;;
	esac
fi




#
# Dependency Installation & Critical package Reinstallation
#
# Update and force-reinstall critical packages
clear
echo "
	Help Pages:
	https://www.reddit.com/r/debian/comments/ok13mj/comment/h552i6a/
	https://docs.flatpak.org/en/latest/introduction.html
	https://en.wikipedia.org/wiki/Snap_(software)
"
if confirm "Reinstall/install ${pkgs[*]} and update all native binaries, flatpaks and snaps"; then
	# Remove old configurations
	chainer "rm -rf /etc/ssh /etc/rsyslog.d /etc/rsyslog.conf"
	#
	# Update all packages
	apt-get update --error-on=any || exit 5
	apt-get full-upgrade --no-install-recommends -y
	#
	# Install script dependencies
	secure_install "${hard_deps[@]}" || exit 6
	#
	# Install packages heavily encouraged to have installed
	for pkg in "${soft_deps[@]}"; do
		secure_install "$pkg"
	done
	#
	# Enable unattended upgrades
	chainer "dpkg-reconfigure --priority=low unattended-upgrades"
	#
	# Start auditd logging
	chainer "systemctl restart auditd"
	#
	# Create empty/default configuration files for binaries
	for file_path in "${placeholder_configs[@]}"; do
		chainer "touch $file_path"
	done
	#
	# Update flatpaks and snap packages respectively
	chainer\
		"command -v flatpak >/dev/null 2>/dev/null"\
		"flatpak update -y"
	chainer\
		"command -v snap >/dev/null 2>/dev/null"\
		"snap refresh"
fi
#
# Uninstall hacking packages
if confirm "Remove reconissance tools from the system (i.e. johntheripper, aircrack-ng, etc.)"; then
	for pkg in "${reconissiance_pkgs[@]}"; do
	dpkg --purge --force-depends "$pkg"
done
apt-get autoremove --purge
fi
#
# Remove netcat and nc binaries manually
if confirm "Manually delete the netcat and nc binaries (to avoid breaking dependencies)"; then
	chainer "rm -f /usr/bin/nc /usr/bin/netcat"
fi





#
# Kernel Hardening
#
clear
echo "
	Help Pages:
	https://www.tecmint.com/sysctl-command-examples/
"
if confirm "Apply hardened kernel configurations via sysctl"; then
	# Stage and apply kernel configurations
	chainer\
		"install -m 0640 -o root -g root -D general-confs/kernel.conf /etc/sysctl.d/99-security.conf"\
		"sysctl -p /etc/sysctl.d/99-security.conf"\
		"sysctl --system"
	if confirm "Disable IPv6 networking at the kernel level"; then
		chainer\
			"install -m 0640 -o root -g root -D general-confs/kernel-no-ipv6.conf /etc/sysctl.d/99-disable-ipv6.conf"\
			"sysctl -p /etc/sysctl.d/99-disable-ipv6.conf"\
			"sysctl --system"
	fi
fi





#
# User & Group Auditing
#
if confirm "Configure user & authentication management"; then
# Get authorized users and administrator users
echo "
	ℹ️: Comma-seperated entries only (i.e. john,jane,chris)
	⚠️: Active Directory users not included!
"
read -rp 'Users allowed on the system: ' authorized
read -rp 'Admins on the system: ' admins
read -rp 'Groups exclusive to admins: ' administrative_groups
#
# Parse provided user input into arrays
	IFS=, read -ra authorized <<< "$authorized"
	IFS=, read -ra admins <<< "$admins"
	IFS=, read -ra administrative_groups <<< "$administrative_groups"
	#
	# Audit users & their groups
	clear
	for user in $(getent passwd | awk -F: '($1 != "root") && ($7 !~ /(nologin|false)$/) { print $1 }'); do
		# Skip user if user is the user running the script
		[ "$user" = "$SUDO_USER" ] && continue
		#
		# Sync is a known false-postiive
		[ "$user" = 'sync' ] && continue
		#
		# Break the loop if any of the required variables are missing
		[[ -z "$authorized" || -z "$admins" || -z "$administrative_groups" ]] &&\
			echo "⚠️: Missing input for one of the 3 prompts; skipping user management..." &&\
			break
		#
		# Check if user is authorized or an admin
		found=false
		for authUser in "${authorized[@]}" "${admins[@]}"; do
			if [[ "$user" = "$authUser" ]]; then
				found='true'
				break
			fi
		done
		#
		# Delete unauthorized users
		if [[ "$found" = 'false' ]]; then
			confirm "Do you want to delete $user" && chainer "userdel $user"
			continue
		fi
		#
		# Remove admin groups from non-admin authorized users
		is_admin='false'
		for admin in "${admins[@]}"; do
			if [[ "$user" == "$admin" ]]; then
				is_admin='true'
				break
			fi
		done
		#
		# Cleanly iterate through administrative_groups to remove user
		if [[ "$is_admin" == false ]]; then
			for group in "${administrative_groups[@]}"; do
				gpasswd -d "$user" "$group"
			done
		fi
		#
		# No one should be in these groups
		for group in "${protected_groups[@]}"; do
			gpasswd -d "$user" "$group"
		done
	done
	#
	# Purge Crontabs
	clear
	if confirm "Delete crontabs for all users (to remove persistent backdoors)"; then
		for user in $(getent passwd | cut -d: -f1); do
			chainer "crontab -ru $user 2>/dev/null"
		done
	fi
	#
	# Demote users found with UID 0 that isn't root
	clear
	for uid_zero_user in $(getent passwd | awk -F: '($3 = 0 && $1 != "root") { print $1 }'); do
		confirm "Should ($uid_zero_user) have UID 0 (aka root privileges)?" ||\
			chainer "usermod -u $temp_id $uid_zero_user" &&\
			(( temp_id-- ))
	done
	#
	# Demote groups with GID 0 that aren't named root
	clear
	for gid_zero_user in $(getent group | awk -F: '($3 = 0 && $1 != "root") { print $1 }'); do
		confirm "Should ($gid_zero_user) have GID 0 (which isn't as bad as a UID 0 user but still poses minor risk)" ||\
			chainer groupmod -g "$temp_id" "$gid_zero_user" &&\
			(( temp_id-- ))
	done
fi





#
# PAM, Password Quality & Password Security
#
echo "
	Help Pages:
	https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/managing_smart_cards/pam_configuration_files
	https://unix.stackexchange.com/questions/461022/answer/461025
"
if confirm "Configure PAM and password quality/age policies to secure defaults"; then
	# Backup existing PAM pwquality template
	mv /usr/share/pam-configs/pwquality{,.disabled} 2>/dev/null
	#
	# Insert our PAM pwquality template and pwquality configuration
	chainer\
		"install -m 0640 -o root -g root -D general-confs/pwquality /usr/share/pam-configs/pwquality"\
		"install -m 0640 -o root -g root -D general-confs/pwquality.conf /etc/security/pwquality.conf"
	#
	# Reject login requests for users with no password
	chainer "sed -i~ 's/[[:space:]]*nullok//g' /usr/share/pam-configs/unix"
	#
	# Enforce Password Age Policies (Applies exclusively to non-system users (UID >= 1000))
	for user in $(getent passwd | awk -F: '$3 >= 1000 { print $1 }'); do
		# Skips the iterated user if they're the user running the script
		# Apply the password age restrictions to the user
		# Sets the date they last changed their password to right now to avoid accidental lockouts
		chainer\
			"[ $user != $SUDO_USER ]"\
			"chage -m 7 -M 90 -W 14 $user"\
			"chage -d $(date +%Y-%m-%d) $user"
	done
	#
	# Apply global defaults via login.defs
	for entry in "${login_def_configs[@]}"; do
		safe_add "$entry" /etc/login.defs
	done
	#
	# Move any password hashes from the passwd file to the shadow file to protect password hashes
	chainer "pwconv"
	#
	# Check users with duplicate usernames and ask if they should be removed
	chainer "pwck -r"
	#
	# Update PAM configurations
	chainer "pam-auth-update --force --package"
fi





#
# Default Firewall Rules (UFW)
#
echo "
	Help Pages:
	https://help.ubuntu.com/community/UFW

	Next up - Default Firewall Rules (UFW)
" && pause
#
# Ensures necessary kernel modules are loaded
for module in "${firewall_kernel_modules[@]}"; do
	lsmod | grep -q "^${module}" || chainer "modprobe $module"
done
#
# Default Rules
chainer\
	"ufw reset"\
	"ufw --force enable"\
	"ufw default deny incoming"\
	"ufw default allow outgoing"





#
# Service Management
#
echo "
	Help Pages:
	https://serverfault.com/questions/840999

	Next up - Service Management
"
#
# Uninstall insecure packages/services
if confirm "Remove insecure/legacy packages and services (e.g., telnetd, snmp, finger)"; then
	chainer\
		"apt-get remove --purge -y ${insecure_pkgs[@]}"\
		"apt-get autoremove --purge"
	for service in "${insecure_services[@]}"; do
		chainer "decommission $service"
	done
fi
#
# Ask for services which are to be removed
if confirm "Would you like to audit every service on the system"; then
	removed_service=$(checklist "Choose services to REMOVE" checklist "${services[@]}")
	for service in "${services[@]}"; do
		# Mark any service that was selected to be removed, to be removed.
		is_del=
		for kept_service in $removed_service; do
			[ "$service" = "$kept_service" ] && is_del=true && break
		done
		#
		# If service was marked to be removed, uninstall if possible; if not, fallback to disable and masking.
		if [[ "$is_del" = 'true' ]]; then
			service_file=$(systemctl show -p FragmentPath --value "$service")
			if [[ -f "$service_file" ]]; then
				service_pkg=$(dpkg -S "$service_file" | cut -d: -f1)
				chainer "apt-get remove --purge -y $service_pkg || decommission $service"
			fi
		else
			# If not removed/disabled, configure some small patches if patches for the service exists.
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
					install -m 0640 -o root -g root\
						-D general-confs/apache2.conf /etc/apache2/conf-enabled/99-security.conf
				;;
			esac
		fi
	done
fi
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
echo "
	Help Pages:
	https://www.redhat.com/en/blog/linux-file-permissions-explained
"
#
# Add Sticky Bit to world-writable directories
find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod -f +t {} +
#
# For files with an invalid owner user/group, change the owner user/group to root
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
	chmod -f 640 /etc/shadow /etc/gshadow
else
	chown root:root /etc/shadow /etc/gshadow
	chmod -f 600 /etc/shadow /etc/gshadow
fi
chmod -f 644 /etc/passwd /etc/group
chmod -f 440 /etc/sudoers
#
# Ensure only root can read the bootloader config
chown root:root /boot/grub/grub.cfg || chown root:root /boot/grub2/grub.cfg
chmod -f 700 /boot
chmod -f 600 /boot/grub/grub.cfg || chmod -f 600 /boot/grub2/grub.cfg
chmod -f o-rx /boot
#
# Secure cron tabs and directories
chown root:root /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d /etc/cron.allow /etc/at.allow
chmod -f 600 /etc/crontab
chmod -f 700 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
#
# Prevent non-root users from viewing kernel symbol maps
chmod -f 600 /boot/System.map-*
#
# Secure sudoers configuration
chown -R root:root /etc/sudoers.d
chmod -f 750 /etc/sudoers.d
chmod -f 440 /etc/sudoers.d/*
#
# Secure SSH configurations
chown -R root:root /etc/ssh /etc/ssh/sshd_config  /etc/ssh/sshd_config.d
chmod -f 700 /etc/ssh /etc/ssh/sshd_config.d
chmod -f 600 /etc/ssh/*_key /etc/ssh/sshd_config /etc/cron.allow /etc/at.allow /etc/ssh/sshd_config.d/*.conf
chmod -f 644 /etc/ssh/*.pub
#
# Secure MOTD/banners are secured
chown root:root /etc/issue /etc/issue.net /etc/motd
chmod -f 644 /etc/issue /etc/issue.net /etc/motd
#
# Ensure log files are secured
chown root:root /var/log
chmod -f 750 /var/log
#
# Secure rsyslog or syslog-ng configs
chown root:root /etc/rsyslog.conf /etc/rsyslog.d/*
chmod -f 640 /etc/rsyslog.conf /etc/rsyslog.d/*
#
# Secure Auditd logs and configs
chown root:root /etc/audit/audit.rules /etc/audit/auditd.conf
chmod -f 640 /etc/audit/audit.rules /etc/audit/auditd.conf
#
# Restrict dmesg access
chmod -f 700 /bin/dmesg || chmod -f 700 /usr/bin/dmesg
#
# Secure existing home directories (non-recursive to avoid breaking apps)
chmod -f 700 /home/*
#
# Secure global shell profiles
chown root:root /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*
chmod -f 644 /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*
#
# Ensure sticky-bit on world-writable dirs
chmod -f +t /tmp /var/tmp /dev/shm




#
# Lockout Policies
#
# Lock out an account temporarily with 3 consecutive bad passwords
clear
echo "
	Help Pages:
	https://linux.die.net/man/8/faillock
"
if confirm "Enable account lockout policies via faillock"; then
	chainer\
		"install -m 0640 -o root -g root -D/general-confs/faillock /usr/share/pam-configs/faillock"\
		"install -m 0640 -o root -g root -D general-confs/faillock_reset /usr/share/pam-configs/faillock_reset"\
		"install -m 0640 -o root -g root -D general-confs/faillock_notify /usr/share/pam-configs/faillock_notify"\
		"pam-auth-update --package"
fi
#
# Disable guest and automatic logon in lightdm (and backup the original lightdm.conf as needed)
if [[ -d '/etc/lightdm' ]]; then
	echo "🚧: LightDM detected; disabling guest and automatic logon..."
	sed -Ei~ "s/^# allow-guest.*/allow-guest=false/" /etc/lightdm/lightdm.conf
	sed -Ei "s/^# AutomaticLogin.*/AutomaticLogin=false/" /etc/lightdm/lightdm.conf
fi
#
# Apply a strong MOTD
if confirm "Apply a strong MOTD"; then
	chainer\
		"install -m 640 -o root -g root -D general-confs/motd /etc/motd"\
		"install -m 640 -o root -g root -D general-confs/motd /etc/issue"\
		"install -m 640 -o root -g root -D general-confs/motd /etc/issue.net"
fi




#
# Exit
#
# Clear terminal & exit successfully
clear
exit 0