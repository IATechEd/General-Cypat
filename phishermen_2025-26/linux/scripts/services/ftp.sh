#!/usr/bin/env bash
#
# secure-ftp.sh
# A script to automate securing vsftpd on Linux Mint/Ubuntu/Debian.
#
# DISCLAIMER:
# - Use at your own risk. Test on a VM or non-production system first.
# - Review and modify settings to fit your needs.
# ---------------------------------------------------------------------

set -euo pipefail

VSFTPD_CONFIG="/etc/vsftpd.conf"
BACKUP_VSFTPD_CONFIG="/etc/vsftpd.conf.bak.$(date +%F-%T)"
CERT_DIR="/etc/ssl/private"
CERT_FILE="$CERT_DIR/vsftpd.pem"
USERLIST_FILE="/etc/vsftpd.userlist"
PASSIVE_MIN_PORT="50000"
PASSIVE_MAX_PORT="50100"

function check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "Please run this script as root (or with sudo)."
    exit 1
  fi
}

function ensure_vsftpd_installed() {
  echo "Checking if vsftpd is installed..."
  if ! dpkg -l | grep -qw vsftpd; then
    echo "vsftpd is not installed."
    exit 1
  fi
}

function backup_vsftpd_config() {
  echo "Backing up current vsftpd configuration to $BACKUP_VSFTPD_CONFIG..."
  cp "$VSFTPD_CONFIG" "$BACKUP_VSFTPD_CONFIG"
}

function configure_ufw() {
  echo "Configuring UFW rules for FTP..."

  # If you have a ufw 'vsftpd' or 'FTP' app profile, you can do:
  #   ufw allow 'FTP'
  # However, we will explicitly allow ports for clarity:
  ufw allow 21/tcp

  # Allow FTPS control channel (default 990) if you plan to use it:
  ufw allow 990/tcp

  # Allow passive port range
  ufw allow $PASSIVE_MIN_PORT:$PASSIVE_MAX_PORT/tcp

  # Force-enable UFW
  ufw --force enable
}

function harden_vsftpd_config() {
  echo "Hardening vsftpd configuration..."

  # Disable anonymous login
  sed -i 's/^#*\s*anonymous_enable\s*=.*/anonymous_enable=NO/' "$VSFTPD_CONFIG"

  # Enable local user login
  sed -i 's/^#*\s*local_enable\s*=.*/local_enable=YES/' "$VSFTPD_CONFIG"

  # Allow write commands for local users
  sed -i 's/^#*\s*write_enable\s*=.*/write_enable=YES/' "$VSFTPD_CONFIG"

  # Chroot local users to their home directories
  sed -i 's/^#*\s*chroot_local_user\s*=.*/chroot_local_user=YES/' "$VSFTPD_CONFIG"

  # Allow writable chroot (if you need users to write inside their chroot)
  sed -i 's/^#*\s*allow_writeable_chroot\s*=.*/allow_writeable_chroot=YES/' "$VSFTPD_CONFIG"

  # Enable SSL/TLS
  sed -i 's/^#*\s*ssl_enable\s*=.*/ssl_enable=YES/' "$VSFTPD_CONFIG"

  # If there's no combined PEM file, generate a self-signed cert
  if [[ ! -f "$CERT_FILE" ]]; then
    echo "Generating self-signed certificate for vsftpd..."
    mkdir -p "$CERT_DIR"
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
      -keyout "$CERT_FILE" \
      -out "$CERT_FILE" \
      -subj "/C=US/ST=State/L=City/O=Organization/OU=Department/CN=$(hostname)"
  fi

  # Specify the certificate and key file (vsftpd uses a combined PEM)
  sed -i "s|^#*\s*rsa_cert_file\s*=.*|rsa_cert_file=$CERT_FILE|" "$VSFTPD_CONFIG"
  sed -i "s|^#*\s*rsa_private_key_file\s*=.*|rsa_private_key_file=$CERT_FILE|" "$VSFTPD_CONFIG"

  # Enforce TLS usage and disable older protocols
  sed -i 's/^#*\s*ssl_tlsv1\s*=.*/ssl_tlsv1=YES/' "$VSFTPD_CONFIG"
  sed -i 's/^#*\s*ssl_sslv2\s*=.*/ssl_sslv2=NO/' "$VSFTPD_CONFIG"
  sed -i 's/^#*\s*ssl_sslv3\s*=.*/ssl_sslv3=NO/' "$VSFTPD_CONFIG"

  # Disable anonymous SSL (since we disabled anonymous access anyway)
  sed -i 's/^#*\s*allow_anon_ssl\s*=.*/allow_anon_ssl=NO/' "$VSFTPD_CONFIG"

  # Force TLS session re-use, preventing security issues with repeated sessions
  if ! grep -q '^require_ssl_reuse=' "$VSFTPD_CONFIG"; then
    echo "require_ssl_reuse=YES" >> "$VSFTPD_CONFIG"
  else
    sed -i 's/^require_ssl_reuse=.*/require_ssl_reuse=YES/' "$VSFTPD_CONFIG"
  fi

  # Disable SSL for data if user is not logged in via SSL
  sed -i 's/^#*\s*ssl_ciphers\s*=.*/ssl_ciphers=HIGH/' "$VSFTPD_CONFIG"
  
  # Hide vsftpd version in the banner to prevent information leakage
  if grep -q '^ftpd_banner=' "$VSFTPD_CONFIG"; then
    sed -i 's/^ftpd_banner=.*/ftpd_banner=Welcome to the secure FTP server./' "$VSFTPD_CONFIG"
  else
    echo "ftpd_banner=Welcome to the secure FTP server." >> "$VSFTPD_CONFIG"
  fi

  # Limit the number of connections per IP
  if ! grep -q '^max_per_ip=' "$VSFTPD_CONFIG"; then
    echo "max_per_ip=5" >> "$VSFTPD_CONFIG"
  else
    sed -i 's/^max_per_ip=.*/max_per_ip=5/' "$VSFTPD_CONFIG"
  fi

  # Set idle session timeout
  if ! grep -q '^idle_session_timeout=' "$VSFTPD_CONFIG"; then
    echo "idle_session_timeout=300" >> "$VSFTPD_CONFIG"
  else
    sed -i 's/^idle_session_timeout=.*/idle_session_timeout=300/' "$VSFTPD_CONFIG"
  fi

  # Set data connection timeout
  if ! grep -q '^data_connection_timeout=' "$VSFTPD_CONFIG"; then
    echo "data_connection_timeout=300" >> "$VSFTPD_CONFIG"
  else
    sed -i 's/^data_connection_timeout=.*/data_connection_timeout=300/' "$VSFTPD_CONFIG"
  fi

  # Restrict the range of passive ports
  if ! grep -q '^pasv_min_port=' "$VSFTPD_CONFIG"; then
    echo "pasv_min_port=$PASSIVE_MIN_PORT" >> "$VSFTPD_CONFIG"
  else
    sed -i "s/^pasv_min_port=.*/pasv_min_port=$PASSIVE_MIN_PORT/" "$VSFTPD_CONFIG"
  fi

  if ! grep -q '^pasv_max_port=' "$VSFTPD_CONFIG"; then
    echo "pasv_max_port=$PASSIVE_MAX_PORT" >> "$VSFTPD_CONFIG"
  else
    sed -i "s/^pasv_max_port=.*/pasv_max_port=$PASSIVE_MAX_PORT/" "$VSFTPD_CONFIG"
  fi

  # Enable logging
  sed -i 's/^#*\s*xferlog_enable\s*=.*/xferlog_enable=YES/' "$VSFTPD_CONFIG"
  sed -i 's/^#*\s*xferlog_std_format\s*=.*/xferlog_std_format=YES/' "$VSFTPD_CONFIG"

  # Optional: Restrict access to specific users in /etc/vsftpd.userlist
  if ! grep -q '^userlist_enable=' "$VSFTPD_CONFIG"; then
    echo "userlist_enable=YES" >> "$VSFTPD_CONFIG"
    echo "userlist_deny=NO" >> "$VSFTPD_CONFIG"
    echo "userlist_file=$USERLIST_FILE" >> "$VSFTPD_CONFIG"
  else
    sed -i 's/^userlist_enable=.*/userlist_enable=YES/' "$VSFTPD_CONFIG"
    sed -i 's/^userlist_deny=.*/userlist_deny=NO/' "$VSFTPD_CONFIG"
    sed -i "s|^userlist_file=.*|userlist_file=$USERLIST_FILE|" "$VSFTPD_CONFIG"
  fi
}

function secure_userlist() {
  echo "Securing vsftpd user list..."
  touch "$USERLIST_FILE"

  # Example: Only allow "turret" (replace or add more as needed)
  # If you want additional local users to log in, add them below.
  if ! grep -q '^turret$' "$USERLIST_FILE"; then
    echo "turret" >> "$USERLIST_FILE"
  fi

  chmod 600 "$USERLIST_FILE"
}

function start_vsftpd() {
  echo "Starting (and enabling) vsftpd service..."
  systemctl enable vsftpd --now
  # Alternatively: systemctl start vsftpd
}

function finalize() {
  echo "FTP hardening script completed."
  echo "Please verify FTP connectivity using an FTPS-capable client."
}

#--- MAIN ----------------------------------------------------------------------

check_root
ensure_vsftpd_installed
backup_vsftpd_config
configure_ufw
harden_vsftpd_config
secure_userlist
start_vsftpd
finalize

exit 0
