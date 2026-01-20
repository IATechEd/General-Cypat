#!/bin/bash
#
# Setup
#
# End script on error, error if called missing variable, error if a part of a pipeline errors.
set -euo pipefail
#
# Variables and helper functions
"source" ../.allrc
sshConfig="/etc/ssh/sshd_config"
backupConfig="/etc/ssh/sshd_config~"
#
# Backup configurations
cp -p "$sshConfig" "$backupConfig"
echo "ℹ️: Backups created at $backupConfig"
#
# Helper function to safely set SSH configurations
setSshConfig() {
	local key="$1"
	local value="$2"
	
	if grep -qE "^#?\s*${key}\s+" "$sshConfig"; then
		sed -i "s|^\s*#\?\s*${key}\s\+.*|${key} ${value}|" "$sshConfig"
	else
		echo "${key} ${value}" >>"$sshConfig"
	fi

	# Verify the setting was applied correctly
	if sshd -T | grep -qi "^${key} ${value}$"; then
		echo "✅: $key set to $value"
	else
		echo "❌: Failed to set $key to $value"
		return 1
	fi
}





#
# SSH Setup/Integrity Verification
#
# Install SSH, unmask, enable and start its daemon.
echo "🚧: Install/reinstalling SSH..."
chainer "secInstall openssh-server openssh-client" || exit 6
chainer "systemctl unmask sshd ssh" || exit 6
chainer "systemctl enable --now sshd ssh" || exit 6
chainer "ssh-keygen -A" || exit 6 # https://unix.stackexchange.com/questions/642824/ssh-fails-to-start-due-to-missing-host-keys
chainer "systemctl restart ssh" || exit 6





#
# SSH Hardening
#
# Authentication (no keys, all password)
echo "🚧: Applying SSH setting configurations"
setSshConfig "PermitRootLogin" "no"
setSshConfig "PasswordAuthentication" "yes"
setSshConfig "PubkeyAuthentication" "no"
setSshConfig "PermitEmptyPasswords" "no"
setSshConfig "ChallengeResponseAuthentication" "no"
setSshConfig "UsePAM" "yes"
#
# Connection hardening
setSshConfig "StrictModes" "yes"
setSshConfig "MaxAuthTries" "3"
setSshConfig "LoginGraceTime" "30"
setSshConfig "ClientAliveInterval" "300"
setSshConfig "ClientAliveCountMax" "2"
#
# Feature lockdown
setSshConfig "X11Forwarding" "no"
setSshConfig "AllowTcpForwarding" "no"
setSshConfig "PrintMotd" "no"
#
# SSH Group Check
if getent group ssh &>/dev/null; then
    members=$(getent group ssh | awk -F: '{print $3, $4}')
    if [ -n "$members" ]; then
        echo "
			The following users are in the SSH group and may be able to SSH into this machine:
			$members
        "
    else
        echo "ℹ️: Group \"ssh\" exists but has no members"
    fi
else
    echo "ℹ️: Group \"ssh\" doesn't exist in the group lists"
fi





#
# Configuration Validation
#
# Validates configurations and restarts SSH
echo "🚧: Validating configuration(s)..."
if sshd -t ; then
    systemctl restart ssh
    echo "
		✅: SSH configuration validated successfully
		🚧: SSH service restarting
    "
else
    echo "❌: Configuration validation failed. Reverting to backupConfigs..."
    cp -p "$backupConfig" "$sshConfig"
    systemctl restart ssh
    exit 1
fi





#
# UFW Exemption
#
read -rp "What's the SSH port for this machine? (Enter nothing for default): " port
if [[ $port =~ $numberCheck ]]; then
    ufw allow in "$port"/tcp && echo "✅: Exempted port ($port/tcp)"
else
    echo "❌: No valid port number provided, exempting default SSH port (22/tcp)"
    ufw allow in 22/tcp
fi





#
# Exit
#
exit 0