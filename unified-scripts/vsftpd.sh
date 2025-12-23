#!/bin/bash
# ENSURE to stop the service before running the script because this will configure then validate it and ensure it starts
# READ the README so nothing conflicts with the script and brick the service


#exits on error/failure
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


# Script Variables
VSFTPD_CONFIG="/etc/vsftpd.conf"
BACKUP="/etc/vsftpd.conf.bak"
CERT_DIR=/etc/ssl/private
CERT_FILE="$CERT_DIR/vsftpd.pem"

echo "🚧: Updating and (re)installing VSFTPD..."
apt update
apt install vsftpd openssl -y


# Ensure VSFTPD is allowed to start
systemctl enable vsftpd


# Backing up VSFTPD configurations
cp -p "$VSFTPD_CONFIG" "$BACKUP"
echo "✅: Backed up VSFTPD confugrations to $BACKUP"

if [[ ! -f "$CERT_FILE" ]]; then
    echo "====== Generating TLS certificate"
    openssl req -x509 -nodes -days 365 \
        -newkey rsa:4096 \
        -keyout "$CERT_FILE" \
        -out "$CERT_FILE" \
        -subj "/CN=FTP Server"

    chmod 600 "$CERT_FILE"
fi

# Function to apply VSFTPD configurations
setConfig() {
    local key="$1"
    local value="$2"

    if grep -qE "^#?\s*${key}=" "$VSFTPD_CONFIG"; then
        sed -i "s|^\s*#\?\s*${key}=.*|${key}=${value}|" "$VSFTPD_CONFIG"
    else
        echo "${key}=${value}" >> "$VSFTPD_CONFIG"
    fi
}

echo "🚧: Applying secure VSFTPD configurations..."
# Disable anonymous access
setConfig "anonymous_enable" "NO"


# Local users only
setConfig "local_enable" "YES"
setConfig "write_enable" "YES"


# Change Root (Anchor) users to their home directories
setConfig "chroot_local_user" "YES"
setConfig "allow_writeable_chroot" "YES"


# Restrict file permissions
setConfig "local_umask" "022"


# Disable risky features
setConfig "dirmessage_enable" "NO"
setConfig "xferlog_enable" "YES"
setConfig "port_enable" "NO"


# Enable Logging
setConfig "log_ftp_protocol" "YES"
setConfig "vsftpd_log_file" "/var/log/vsftpd.log"


# Connection limits (brute-force mitigation)
setConfig "max_clients" "10"
setConfig "max_per_ip" "3"
setConfig "pasv_enable" "YES"
setConfig "pasv_min_port" "40000"
setConfig "pasv_max_port" "40100"


# Banner
setConfig "ftpd_banner" "Authorized access only."


# TLS Hardening
setConfig "ssl_enable" "YES"
setConfig "rsa_cert_file" "$CERT_FILE"
setConfig "rsa_private_key_file" "$CERT_FILE"


# Force Encryption
setConfig "force_local_logins_ssl" "YES"
setConfig "force_local_data_ssl" "YES"


# Disable Weak SSL
setConfig "ssl_sslv2" "NO"
setConfig "ssl_sslv3" "NO"
setConfig "ssl_tlsv1" "NO"
setConfig "ssl_tlsv1_1" "NO"
setConfig "ssl_tlsv1_2" "YES"


# Strong ciphers
setConfig "ssl_ciphers" "HIGH"


# Hide users
setConfig "userlist_enable" "YES"
setConfig "userlist_deny" "NO"
setConfig "require_ssl_reuse" "NO"


echo "🚧: Validating VSFTPD configuration..."
if vsftpd "$VSFTPD_CONFIG" &>/dev/null; then
    systemctl restart vsftpd
    echo "✅: VSFTPD started securely"
else
    echo "❌: Configuration validation error; reverting to backup(s)..."
    cp -p "$BACKUP" "$VSFTPD_CONFIG"
    systemctl restart vsftpd
    exit 1
fi


echo "🚧: Adding UFW exemptions for VSFTPD..."
# Verify defaults and force-enable UFW
ufw default deny incoming
ufw default allow outgoing
if ! ufw status |grep -q "Status: active"; then
    ufw --force enable
fi

# Main VSFTPD control port
ufw allow 21/tcp

# Passive VSFTPD ports
ufw allow 40000:40100/tcp


echo "✅: VSFTPD configurations complete"
