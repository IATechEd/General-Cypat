#!/bin/bash
# ENSURE to stop the service before running the script because this will configure then validate it and ensure it starts
# READ the README so nothing conflicts with the script and brick the service


# End script on error, error if called missing variable, error if part of pipeline errors.
set -euo pipefail


# Permission Check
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


# Script variables
SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP="/etc/ssh/sshd_config.bak"

echo "🚧: Upgrading and/or (re)installing SSH..."
apt update -y
apt install --only-upgrade -y openssh-server openssh-client


# Ensure SSH is enabled and running
systemctl enable --now ssh


# Create configuration backups
cp -p "$SSHD_CONFIG" "$BACKUP"
echo "ℹ️: Backup created at $BACKUP"

#function to safely set ssh configs
setConfig() {
    local key="$1"
    local value="$2"

    if grep -qE "^#?\s*${key}\s+" "$SSHD_CONFIG"; then
        sed -i "s|^\s*#\?\s*${key}\s\+.*|${key} ${value}|" "$SSHD_CONFIG"
    else
        echo "${key} ${value}" >> "$SSHD_CONFIG"
    fi
}

echo "🚧: Applying SSH setting configurations"
# Authentication (PASSWORD-BASED, NO KEYS)
setConfig "PermitRootLogin" "no"
setConfig "PasswordAuthentication" "yes"
setConfig "PubkeyAuthentication" "no"
setConfig "PermitEmptyPasswords" "no"
setConfig "ChallengeResponseAuthentication" "no"
setConfig "UsePAM" "yes"

# Connection hardening
setConfig "StrictModes" "yes"
setConfig "MaxAuthTries" "3"
setConfig "LoginGraceTime" "30"
setConfig "ClientAliveInterval" "300"
setConfig "ClientAliveCountMax" "2"

# Feature lockdown
setConfig "X11Forwarding" "no"
setConfig "AllowTcpForwarding" "no"
setConfig "PrintMotd" "no"

# Validates configurations and restarts SSH
echo "🚧: Validating configuration(s)..."
if sshd -t ; then
    systemctl restart ssh
    echo -e "✅: SSH configuration validated successfully \n✅: SSH service restarted successfully"
else   
    echo "❌: Configuration validation failed. Reverting to backups..."
    cp -p "$BACKUP" "$SSHD_CONFIG"
    systemctl restart ssh
    exit 1
fi

# setting up firewall config
echo "🚧: Adding UFW exemptions for SSH"
ufw allow ssh

if ! ufw status | grep -q  "Status: active"; then
    ufw --force enable
fi

# List SSH group members
if getent group ssh &>/dev/null; then
    MEMBERS=$(getent group ssh | awk -F: '{print $3, $4}')
    if [[ -n "$MEMBERS" ]]; then
        echo "$MEMBERS"
    else
        echo "ℹ️: Group \"ssh\" exists but has no members"
    fi
else
    echo "ℹ️: Group \"ssh\" doesn't exist in the group lists"
fi

echo "✅: SSH configurations settings applied."