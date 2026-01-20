#!/bin/bash
#
# Setup
#
# End script on error, error if called missing variable, error if a part of a pipeline errors.
set -euo pipefail
#
# Script Variables
vsftpdConfig="/etc/vsftpd.conf"
backup="/etc/vsftpd.conf.bak"
certDir=/etc/ssl/private
certFile="$certDir/vsftpd.pem"
#
# Helper function to apply VSFTPD configurations
setVsftpdConfig() {
    local key="$1"
    local value="$2"
    
    if grep -qE "^#?\s*${key}=" "$vsftpdConfig"; then
        sed -i "s|^\s*#\?\s*${key}=.*|${key}=${value}|" "$vsftpdConfig"
    else
        echo "${key}=${value}" >>"$vsftpdConfig"
    fi
}
#
# Backup existing configurations
cp -p "$vsftpdConfig" "$backup"
echo "✅: Backed up VSFTPD confugrations to $backup"





#
# Install/Verify Integrity of VSFTPD
#
echo "🚧: Installing/reinstalling VSFTPD..."
secInstall vsftpd openssl || exit 6





#
# Harden VSFTPD
#
if ! [ -f "$certFile" ]; then
    echo "🚧: Generating TLS certificate"
    openssl req -x509 -nodes -days 365 -newkey rsa:4096 -keyout "$certFile" -out "$certFile" -subj "/CN=FTP Server"
    chmod 600 "$certFile"
fi
# Apply configurations
echo "🚧: Applying secure VSFTPD configurations..."
#
# Disable anonymous access
setVsftpdConfig "anonymous_enable" "NO"
#
# Local users only
setVsftpdConfig "local_enable" "YES"
setVsftpdConfig "write_enable" "YES"
#
# Chroot/anchor users to their home directories
setVsftpdConfig "chroot_local_user" "YES"
setVsftpdConfig "allow_writeable_chroot" "YES"
#
# Restrict file permissions
setVsftpdConfig "local_umask" "022"
#
# Disable risky features
setVsftpdConfig "dirmessage_enable" "NO"
setVsftpdConfig "xferlog_enable" "YES"
setVsftpdConfig "port_enable" "NO"
#
# Enable Logging
setVsftpdConfig "log_ftp_protocol" "YES"
setVsftpdConfig "vsftpd_log_file" "/var/log/vsftpd.log"
#
# Connection limits (brute-force mitigation)
setVsftpdConfig "max_clients" "10"
setVsftpdConfig "max_per_ip" "3"
setVsftpdConfig "pasv_enable" "YES"
setVsftpdConfig "pasv_min_port" "40000"
setVsftpdConfig "pasv_max_port" "40100"
#
# Banner
setVsftpdConfig "ftpd_banner" "Authorized access only."
#
# TLS Hardening
setVsftpdConfig "ssl_enable" "YES"
setVsftpdConfig "rsa_cert_file" "$certFile"
setVsftpdConfig "rsa_private_key_file" "$certFile"
#
# Force Encryption
setVsftpdConfig "force_local_logins_ssl" "YES"
setVsftpdConfig "force_local_data_ssl" "YES"
#
# Disable Weak SSL
setVsftpdConfig "ssl_sslv2" "NO"
setVsftpdConfig "ssl_sslv3" "NO"
setVsftpdConfig "ssl_tlsv1" "NO"
setVsftpdConfig "ssl_tlsv1_1" "NO"
setVsftpdConfig "ssl_tlsv1_2" "YES"
#
# Strong ciphers
setVsftpdConfig "ssl_ciphers" "HIGH"
#
# Hide users
setVsftpdConfig "userlist_enable" "YES"
setVsftpdConfig "userlist_deny" "NO"
setVsftpdConfig "require_ssl_reuse" "NO"





#
# Configuration Validation
#
echo "🚧: Validating VSFTPD configuration..."
if vsftpd "$vsftpdConfig" &>/dev/null; then
    systemctl restart vsftpd
    echo "✅: VSFTPD started securely"
else
    echo "❌: Configuration validation error; reverting to backup(s)..."
    cp -p "$backup" "$vsftpdConfig"
    systemctl restart vsftpd
    exit 1
fi





#
# UFW Exemption
#
echo "🚧: Adding UFW exemptions for VSFTPD..."
ufw --force enable
ufw allow in 20:21/tcp # Main VSFTPD ports
ufw allow in 990/tcp # Implicit SSL
ufw allow in 40000:40100/tcp # Passive VSFTPD ports





#
# Exit
#
echo "✅: VSFTPD configurations complete"
exit 0