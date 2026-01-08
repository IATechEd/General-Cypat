#!/bin/bash
#
# Setup
#
# End script on error, error if called missing variable, error if a part of a pipeline errors.
set -euo pipefail
#
# Variables and helper functions
"source" ../dealias.sh
sshConfig="/etc/ssh/sshd_config"
backupConfig="/etc/ssh/sshd_config~"
#
# Backup configurations
cp -p "$sshConfig" "$backupConfig"
echo "ℹ️: Backups created at $backupConfig"
#
# Helper function to safely set SSH configurations
setConfig() {
    local key="$1"
    local value="$2"

    if grep -qE "^#?\s*${key}\s+" "$sshConfig"; then
        sed -i "s|^\s*#\?\s*${key}\s\+.*|${key} ${value}|" "$sshConfig"
    else
        echo "${key} ${value}" >> "$sshConfig"
    fi
}
#
# Permission Check
envCheck





#
# SSH setup & Integrity Verification
#
# Install and/or reinstall SSH
echo "🚧: Install/reinstalling SSH..."
secInstall openssh-server openssh-client
#
# Ensure the SSH + its daemon is enabled and running
systemctl unmask sshd ssh
systemctl enable --now sshd ssh





#
# SSH Hardening
#
# Authentication (PASSWORD-BASED, NO KEYS)
echo "🚧: Applying SSH setting configurations"
setConfig "PermitRootLogin" "no"
setConfig "PasswordAuthentication" "yes"
setConfig "PubkeyAuthentication" "no"
setConfig "PermitEmptyPasswords" "no"
setConfig "ChallengeResponseAuthentication" "no"
setConfig "UsePAM" "yes"
#
# Connection hardening
setConfig "StrictModes" "yes"
setConfig "MaxAuthTries" "3"
setConfig "LoginGraceTime" "30"
setConfig "ClientAliveInterval" "300"
setConfig "ClientAliveCountMax" "2"
#
# Feature lockdown
setConfig "X11Forwarding" "no"
setConfig "AllowTcpForwarding" "no"
setConfig "PrintMotd" "no"
#
# SSH Group Check
if getent group ssh &>/dev/null; then
    members=$(getent group ssh | awk -F: '{print $3, $4}')
    if [[ -n "$members" ]]; then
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
if [[ $port =~ $numRegex ]]; then
    ufw allow in "$port"/tcp && echo "✅: Exempted port ($port/tcp)"
else
    echo "❌: No valid port number provided, exempting default SSH port (20/tcp)"
    ufw allow in 20/tcp
fi





#
# Exit
#
exit 0