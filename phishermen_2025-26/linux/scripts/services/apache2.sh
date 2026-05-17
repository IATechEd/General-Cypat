#!/usr/bin/env bash
#
# apache2.sh
# Comprehensive Apache web server hardening script for Linux Mint/Ubuntu/Debian.
#
# DISCLAIMER:
# - Use at your own risk. Test on a VM or non-production system first.
# - Review and modify settings to fit your needs.
#
# FEATURES:
# 1) Disable unnecessary Apache modules (autoindex, status, cgi, proxy, etc.)
# 2) Strict SSL/TLS configuration (requires mod_ssl)
# 3) Disable HTTP TRACE
# 4) Add HTTP Strict Transport Security (HSTS) header
# 5) Remove ETag header
# 6) Limit HTTP methods (GET, POST, HEAD only)
# 7) Limit maximum request body size
# 8) Install & configure mod_security2 (WAF) + OWASP Core Rule Set
# 9) Install & configure mod_evasive (basic DDoS/DoS mitigation)
# 10) Security headers and version hiding
# ---------------------------------------------------------------------

set -euo pipefail

###############################################################################
# Global Variables
###############################################################################
APACHE_CONFIG_DIR="/etc/apache2"
MAIN_CONFIG="$APACHE_CONFIG_DIR/apache2.conf"
BACKUP_CONFIG="$APACHE_CONFIG_DIR/apache2.conf.bak.$(date +%F-%T)"

SECURITY_CONF="$APACHE_CONFIG_DIR/conf-available/security.conf"
DIR_CONF="$APACHE_CONFIG_DIR/mods-available/dir.conf"
DEFAULT_SITE_CONF="$APACHE_CONFIG_DIR/sites-enabled/000-default.conf"
BACKUP_SUFFIX=".$(date +%F-%T)"

SSL_CONF="$APACHE_CONFIG_DIR/mods-available/ssl.conf"

###############################################################################
# Core Functions
###############################################################################
function check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "Please run this script as root (or with sudo)."
    exit 1
  fi
}

function fix_package_manager() {
  echo "Ensuring package manager is healthy..."
  dpkg --configure -a 2>/dev/null || true
  apt-get --fix-broken install -y 2>/dev/null || true
}

function ensure_apache_installed() {
  echo "Checking if Apache is installed..."
  if ! dpkg -l | grep -qw apache2; then
    echo "Apache2 is not installed."
    exit 1
  fi
}

function ufw_allow_apache() {
  echo "Configuring UFW to allow Apache Secure..."
  sudo ufw allow 'Apache Secure' || true
}

function backup_file() {
  local file=$1
  if [[ -f "$file" ]]; then
    cp "$file" "${file}${BACKUP_SUFFIX}"
    echo "Backed up $file to ${file}${BACKUP_SUFFIX}."
  else
    echo "Warning: $file not found. Skipping backup for this file."
  fi
}

function backup_apache_config() {
  echo "Backing up main Apache configuration to $BACKUP_CONFIG..."
  if [[ -f "$MAIN_CONFIG" ]]; then
    cp -p "$MAIN_CONFIG" "$BACKUP_CONFIG"
  else
    echo "Warning: $MAIN_CONFIG not found."
  fi
}

function enable_headers_module() {
  echo "Enabling Apache headers module..."
  sudo a2enmod headers || true
}

function harden_security_conf() {
  echo "Hardening Apache security configuration..."

  if [[ -f "$SECURITY_CONF" ]]; then
    backup_file "$SECURITY_CONF"
    
    # Set ServerTokens and ServerSignature
    sed -i 's/^ServerTokens\s\+.*/ServerTokens Prod/' "$SECURITY_CONF" || true
    sed -i 's/^ServerSignature\s\+.*/ServerSignature Off/' "$SECURITY_CONF" || true
    
    # Enable basic security headers
    if ! grep -q "X-Content-Type-Options" "$SECURITY_CONF" 2>/dev/null; then
      echo 'Header always set X-Content-Type-Options "nosniff"' >> "$SECURITY_CONF"
    fi
    if ! grep -q "X-XSS-Protection" "$SECURITY_CONF" 2>/dev/null; then
      echo 'Header always set X-XSS-Protection "1; mode=block"' >> "$SECURITY_CONF"
    fi
    if ! grep -q "X-Frame-Options" "$SECURITY_CONF" 2>/dev/null; then
      echo 'Header always set X-Frame-Options "SAMEORIGIN"' >> "$SECURITY_CONF"
    fi
  else
    echo "Warning: $SECURITY_CONF not found."
  fi
}

function disable_directory_listing() {
  echo "Disabling directory listing in Apache..."

  # Disable in main config
  sed -i 's/Options Indexes FollowSymLinks/Options -Indexes +FollowSymLinks/g' "$MAIN_CONFIG" || true

  # Disable in dir.conf
  if [[ -f "$DIR_CONF" ]]; then
    backup_file "$DIR_CONF"
    sed -i 's/Options Indexes/Options -Indexes/g' "$DIR_CONF" || true
  else
    echo "Warning: $DIR_CONF not found."
  fi
}

function remove_default_site() {
  echo "Disabling default Apache site..."

  if [[ -f "$DEFAULT_SITE_CONF" ]]; then
    backup_file "$DEFAULT_SITE_CONF"
    a2dissite 000-default.conf || true
  else
    echo "No default site configuration found at $DEFAULT_SITE_CONF."
  fi
}

function disable_unnecessary_modules() {
  echo "Disabling unnecessary Apache modules..."

  # List of modules to disable
  for mod in autoindex status cgi userdir proxy proxy_http proxy_balancer proxy_ftp; do
    if a2query -m "${mod}" 2>/dev/null | grep -q 'enabled'; then
      a2dismod "${mod}"
      echo "Disabled ${mod} module."
    fi
  done
}

function install_extra_security_packages() {
  echo "Installing additional security packages: mod_security2, CRS, mod_evasive..."

  fix_package_manager
  apt-get update -y
  apt-get install -y libapache2-mod-security2 modsecurity-crs libapache2-mod-evasive

  # Enable the modules
  a2enmod security2 || true
  a2enmod evasive || true

  echo "Additional security packages installed."
}

function apply_extra_hardening() {
  echo "Applying extra hardening measures..."

  # 1) Disable HTTP TRACE
  if grep -q "^TraceEnable" "$SECURITY_CONF" 2>/dev/null; then
    sed -i 's/^TraceEnable.*/TraceEnable off/' "$SECURITY_CONF"
  else
    echo "TraceEnable off" >> "$SECURITY_CONF"
  fi

  # 2) Add HSTS (assuming HTTPS is configured)
  if ! grep -q "Strict-Transport-Security" "$SECURITY_CONF" 2>/dev/null; then
    echo 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"' >> "$SECURITY_CONF"
  fi

  # 3) Remove ETag header
  if ! grep -q "FileETag None" "$SECURITY_CONF" 2>/dev/null; then
    echo "FileETag None" >> "$SECURITY_CONF"
    echo "Header unset ETag" >> "$SECURITY_CONF"
  fi

  # 4) Limit HTTP methods globally: Only allow GET, POST, HEAD
  local limit_config="<Directory /var/www/html>
<LimitExcept GET POST HEAD>
  Require all denied
</LimitExcept>
</Directory>"
  if ! grep -q "LimitExcept" "$MAIN_CONFIG" 2>/dev/null; then
    echo "$limit_config" >> "$MAIN_CONFIG"
  fi

  # 5) Limit request body size (e.g., ~10MB)
  if ! grep -q "LimitRequestBody" "$MAIN_CONFIG" 2>/dev/null; then
    echo "LimitRequestBody 10485760" >> "$MAIN_CONFIG"
  fi

  # 6) Strict SSL/TLS configuration in ssl.conf (requires a2enmod ssl)
  if [[ -f "$SSL_CONF" ]]; then
    # Only allow modern TLS
    sed -i 's/^SSLProtocol .*/SSLProtocol All -SSLv2 -SSLv3 -TLSv1 -TLSv1.1/' "$SSL_CONF" || true
    # Example cipher suite (adjust as needed)
    sed -i 's/^SSLCipherSuite .*/SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!CAMELLIA/' "$SSL_CONF" || true
    if ! grep -q "SSLHonorCipherOrder On" "$SSL_CONF" 2>/dev/null; then
      echo "SSLHonorCipherOrder On" >> "$SSL_CONF"
    fi
  else
    echo "Warning: $SSL_CONF not found or SSL mod not installed. SSL hardening skipped."
  fi

  echo "Extra hardening measures applied."
}

###############################################################################
# Main Execution
###############################################################################
function main() {
  echo "=============================================="
  echo "   Apache Web Server Hardening Script"
  echo "=============================================="
  echo ""

  # Check prerequisites
  check_root
  ensure_apache_installed

  # UFW configuration
  ufw_allow_apache

  # Backup configurations
  backup_apache_config

  # Install security packages
  install_extra_security_packages

  # Enable required modules
  enable_headers_module

  # Apply hardening
  harden_security_conf
  disable_directory_listing
  remove_default_site
  disable_unnecessary_modules
  apply_extra_hardening

  # Restart Apache to apply all changes
  echo "Restarting Apache service to apply all changes..."
  systemctl restart apache2

  echo ""
  echo "=============================================="
  echo "Apache hardening completed successfully!"
  echo "Please review Apache configuration files and test your website functionality."
  echo "=============================================="

  exit 0
}

main