#!/usr/bin/env bash
#
# ultra-secure-nginx.sh
#
# This script extends "secure-nginx.sh" with advanced hardening steps,
# incorporating common best practices for CyberPatriot or high-security
# environments.
#
# DISCLAIMER:
#   - Use at your own risk. Test on a VM or non-production system first.
#   - Review and modify settings to fit your needs (domain names, cert paths, etc.).
#   - Some steps assume Ubuntu/Debian-like systems (using apt, ufw, etc.).
#   - Generating certificates or fully configuring SELinux/AppArmor may require
#     additional manual steps.
#
# Key Enhancements Over secure-nginx.sh:
#   1. Enforce HTTPS with HTTP->HTTPS redirects (sample server blocks).
#   2. Restrict TLS to strong protocols/ciphers; generate DH param.
#   3. Add more security headers (CSP, Referrer-Policy, HSTS).
#   4. Rate limiting (limit_req) and connection limiting (limit_conn).
#   5. Basic WAF support placeholders (ModSecurity or NAXSI).
#   6. Optionally install fail2ban, configure UFW firewall, etc.
#   7. Disable dot-files and disallow dangerous HTTP methods beyond GET/POST/HEAD.
#
# ---------------------------------------------------------------------

set -euo pipefail

# ------------------------------------------------------------------------------
# VARIABLES & PATHS
# ------------------------------------------------------------------------------
NGINX_CONFIG="/etc/nginx/nginx.conf"
BACKUP_NGINX_CONFIG="/etc/nginx/nginx.conf.bak.$(date +%F-%T)"
SECURITY_HEADERS_SNIPPET="/etc/nginx/snippets/security-headers.conf"
SSL_PARAMS_SNIPPET="/etc/nginx/snippets/ssl-params.conf"
DH_PARAMS_FILE="/etc/nginx/dhparam.pem"
CONF_D_DIR="/etc/nginx/conf.d"

# ------------------------------------------------------------------------------
# CHECK ROOT
# ------------------------------------------------------------------------------
function check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "Please run this script as root (or with sudo)."
    exit 1
  fi
}

# ------------------------------------------------------------------------------
# SYSTEM & NGINX INSTALLATION
# ------------------------------------------------------------------------------
function ensure_nginx_installed() {
  echo "Checking if nginx is installed..."
  if ! dpkg -l | grep -qw nginx; then
    echo "Nginx is not installed."
    exit 1
  fi
}

# ------------------------------------------------------------------------------
# OPTIONAL: FIREWALL SETUP (UFW)
# ------------------------------------------------------------------------------
function ufw_allow_nginx() {
  sudo ufw allow 'Nginx HTTPS'
}

# ------------------------------------------------------------------------------
# OPTIONAL: FAIL2BAN INSTALLATION
# ------------------------------------------------------------------------------
function setup_fail2ban() {
  echo "Installing and enabling Fail2ban..."
  apt-get install -y fail2ban

  # Basic config adjustments for Nginx
  cat >/etc/fail2ban/jail.d/nginx.local <<EOF
[nginx-http-auth]
enabled = true

[nginx-botsearch]
enabled = true

[nginx-limit-req]
enabled = true
EOF

  systemctl enable fail2ban
  systemctl start fail2ban
}

# ------------------------------------------------------------------------------
# BACKUP ORIGINAL NGINX CONFIG
# ------------------------------------------------------------------------------
function backup_nginx_config() {
  echo "Backing up current Nginx configuration to $BACKUP_NGINX_CONFIG..."
  cp "$NGINX_CONFIG" "$BACKUP_NGINX_CONFIG"
}

# ------------------------------------------------------------------------------
# GENERATE DIFFIE-HELLMAN PARAM
# ------------------------------------------------------------------------------
function generate_dhparam() {
  if [[ ! -f "$DH_PARAMS_FILE" ]]; then
    echo "Generating strong DH parameters (this may take a while)..."
    openssl dhparam -out "$DH_PARAMS_FILE" 4096
  else
    echo "DH parameters file already exists at $DH_PARAMS_FILE. Skipping."
  fi
}

# ------------------------------------------------------------------------------
# CREATE/UPDATE SECURITY HEADERS SNIPPET
# ------------------------------------------------------------------------------
function create_security_headers_snippet() {
  echo "Creating/updating $SECURITY_HEADERS_SNIPPET..."

  cat <<'EOF' > "$SECURITY_HEADERS_SNIPPET"
# Security Headers Snippet
# Enforce recommended security headers to mitigate common vulnerabilities.

add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "same-origin" always;

# Content Security Policy (CSP) - adjust as needed
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self';" always;

# Strict-Transport-Security (HSTS) - enforces HTTPS. 
# CAUTION: Once enabled, browsers will remember this for 'max-age' seconds.
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
EOF
}

# ------------------------------------------------------------------------------
# CREATE/UPDATE SSL PARAMS SNIPPET
# ------------------------------------------------------------------------------
function create_ssl_params_snippet() {
  echo "Creating/updating $SSL_PARAMS_SNIPPET..."

  cat <<EOF > "$SSL_PARAMS_SNIPPET"
# SSL/TLS configurations for Nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers on;

# Mozilla's recommended modern cipher suites (as of 2025).
ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305';

# Use the strong DH param we generated.
ssl_dhparam $DH_PARAMS_FILE;

# This is optional but recommended if you have OCSP Stapling configured:
# ssl_stapling on;
# ssl_stapling_verify on;
EOF
}

# ------------------------------------------------------------------------------
# HARDEN NGINX CONFIG (server_tokens, limit methods, rate limiting, etc.)
# ------------------------------------------------------------------------------
function harden_nginx_config() {
  echo "Hardening Nginx configuration..."

  #
  # 1. Hide Nginx version (turn off server_tokens)
  #
  sed -i 's/server_tokens on;/server_tokens off;/' "$NGINX_CONFIG" 2>/dev/null || true
  # If no match was found, ensure it's set to off
  if ! grep -q 'server_tokens off;' "$NGINX_CONFIG"; then
    sed -i '/http {/a\    server_tokens off;' "$NGINX_CONFIG"
  fi

  #
  # 2. Include our security-headers snippet if not already present
  #
  if ! grep -q "$SECURITY_HEADERS_SNIPPET" "$NGINX_CONFIG"; then
    sed -i "/http {/a\    include $SECURITY_HEADERS_SNIPPET;" "$NGINX_CONFIG"
  fi

  #
  # 3. Include SSL params snippet if not already present
  #
  if ! grep -q "$SSL_PARAMS_SNIPPET" "$NGINX_CONFIG"; then
    sed -i "/http {/a\    include $SSL_PARAMS_SNIPPET;" "$NGINX_CONFIG"
  fi

  #
  # 4. Set up rate limiting & connection limiting at http context
  #
  #   Here we define "zone=req_limit" for limit_req, and "zone=conn_limit" for limit_conn.
  #
  if ! grep -q "limit_req_zone \$binary_remote_addr zone=req_limit" "$NGINX_CONFIG"; then
    sed -i "/http {/a\    limit_req_zone \$binary_remote_addr zone=req_limit:10m rate=10r/s;" "$NGINX_CONFIG"
  fi

  if ! grep -q "limit_conn_zone \$binary_remote_addr zone=conn_limit" "$NGINX_CONFIG"; then
    sed -i "/http {/a\    limit_conn_zone \$binary_remote_addr zone=conn_limit:10m;" "$NGINX_CONFIG"
  fi

  #
  # 5. For each server block in /etc/nginx/conf.d, or default server blocks,
  #    we inject a location to limit HTTP methods beyond GET, POST, HEAD
  #
  for conf in "$CONF_D_DIR"/*.conf; do
    [ -f "$conf" ] || continue

    # Insert limit_except if not found:
    if ! grep -q "limit_except GET POST HEAD" "$conf"; then
      sed -i '/server {/a\\tlocation / {\n\t\tlimit_except GET POST HEAD { deny all; }\n\n\t\t# Apply rate & conn limiting\n\t\tlimit_req zone=req_limit burst=20 nodelay;\n\t\tlimit_conn conn_limit 10;\n\t}' "$conf"
    fi

    # Insert block for dotfiles
    if ! grep -q "location ~ /\.(?!well-known)" "$conf"; then
      sed -i '/server {/a\\tlocation ~ /\.(?!well-known) {\n\t\tdeny all;\n\t}' "$conf"
    fi
  done
}

# ------------------------------------------------------------------------------
# CREATE SAMPLE SERVER BLOCKS (HTTP->HTTPS REDIRECT, ETC.)
# ------------------------------------------------------------------------------
function create_sample_server_blocks() {
  echo "Creating sample server blocks for HTTP -> HTTPS redirect & SSL..."

  # Basic HTTP->HTTPS redirect
  cat <<'EOF' > /etc/nginx/conf.d/redirect.conf
server {
    listen 80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}
EOF

  # Example HTTPS server block
  # NOTE: You must have valid certificates or Let's Encrypt for your_domain.com
  cat <<'EOF' > /etc/nginx/conf.d/ssl_example.conf
server {
    listen 443 ssl http2;
    server_name your_domain.com;

    # SSL Certificate paths - replace with your actual certificate/key
    ssl_certificate /etc/ssl/certs/your_domain.com.crt;
    ssl_certificate_key /etc/ssl/private/your_domain.com.key;

    # Optionally enable HTTP2 server push or additional settings here

    root /var/www/your_domain.com/html;
    index index.html index.htm;

    # This block is already added if you run harden_nginx_config() above, but here for completeness
    limit_except GET POST HEAD { deny all; }
    limit_req zone=req_limit burst=20 nodelay;
    limit_conn conn_limit 10;

    location ~ /\.(?!well-known) {
        deny all;
    }
}
EOF
}

# ------------------------------------------------------------------------------
# (OPTIONAL) INSTALL & CONFIGURE MODSECURITY (OWASP CRS)
# ------------------------------------------------------------------------------
function setup_modsecurity() {
  echo "Installing ModSecurity for Nginx..."

  apt-get install -y libnginx-mod-security modsecurity-crs

  # Enable modsecurity in nginx.conf or in a snippet
  if ! grep -q 'modsecurity on;' "$NGINX_CONFIG"; then
    sed -i '/http {/a\    modsecurity on;\n    modsecurity_rules_file /etc/nginx/modsec/main.conf;' "$NGINX_CONFIG"
  fi

  # The main config will typically be in /etc/modsecurity/ or /etc/nginx/modsec/
  # You might want to link/copy the CRS config to main.conf or include it:
  mkdir -p /etc/nginx/modsec
  cat <<'EOF' > /etc/nginx/modsec/main.conf
Include /usr/share/modsecurity-crs/owasp-crs.load
SecRuleEngine On
EOF

  # Enable recommended rules in /usr/share/modsecurity-crs/crs-setup.conf
  # Tweak as needed for your environment
  echo "ModSecurity installation done. Adjust /etc/nginx/modsec/main.conf as needed."
}

# ------------------------------------------------------------------------------
# RESTART NGINX
# ------------------------------------------------------------------------------
function restart_nginx() {
  echo "Testing Nginx configuration..."
  nginx -t
  echo "Restarting Nginx service to apply changes..."
  systemctl restart nginx
}

# ------------------------------------------------------------------------------
# FINALIZE
# ------------------------------------------------------------------------------
function finalize() {
  echo "Nginx ultra-hardening script completed."
  echo "Please review your configurations and test thoroughly."
  echo "Remember to acquire valid SSL certificates and adjust domain names, if needed."
  echo "Also consider SELinux/AppArmor, intrusion detection (OSSEC/Wazuh), and thorough log monitoring."
}

# ------------------------------------------------------------------------------
# MAIN
# ------------------------------------------------------------------------------
function main() {
  check_root
  ensure_nginx_installed

  # Optional but highly recommended in a high-security environment:
  setup_fail2ban

  backup_nginx_config
  generate_dhparam

  create_security_headers_snippet
  create_ssl_params_snippet
  harden_nginx_config

  # Create sample server blocks for demonstration (HTTP->HTTPS, SSL, etc.)
  create_sample_server_blocks

  # Optional WAF with ModSecurity:
  setup_modsecurity

  restart_nginx
  finalize
}

main
exit 0
