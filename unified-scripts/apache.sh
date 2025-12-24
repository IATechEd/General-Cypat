#!/bin/bash

apacheConf="/etc/apache2/apache2.conf"
securityConf="/etc/apache2/conf-enabled/99-security.conf"

# Append line if it doesn't already exist
safeAdd() {
    local line="$1"
    local file="$2"
    grep -qF -- "$line" "$file" || echo "$line" >> "$file"
}

echo "[*] Hardening Apache (Module Conflict Fixes)..."

# Comment out Indexing commands in ALL config files 
# This prevents the "Invalid command IndexIgnore" error
echo "[*] Cleaning up orphaned indexing commands..."
find /etc/apache2 -type f -name "*.conf" -exec sed -i 's/^\s*IndexIgnore/# IndexIgnore/g' {} +
find /etc/apache2 -type f -name "*.conf" -exec sed -i 's/^\s*IndexOptions/# IndexOptions/g' {} +

# Fix the "Options" error in main config
sed -i 's/^.*Options.*Indexes.*$/\tOptions None/g' "$apacheConf"

# Disable risky modules (added -f to skip the "Yes, do as I say" prompt)
echo "[*] Disabling risky modules..."
a2dismod -fq autoindex status info

# Hide Version Info
sed -i 's/^ServerTokens.*/ServerTokens Prod/' "$securityConf"
sed -i 's/^ServerSignature.*/ServerSignature Off/' "$securityConf"

#Standardizes the /var/www/ block to 'Options None' and 'AllowOverride None'
echo "[*] Hardening Directory blocks..."
sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$APACHE_CONF"
sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$APACHE_CONF"
sed -i '/<Directory \/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$APACHE_CONF"
sed -i '/<Directory \/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$APACHE_CONF"

#Header configuration
echo "[*] Adding Security Headers..."
safeAdd "<IfModule mod_headers.c>" "$securityConf"
safeAdd "   Header set X-Frame-Options: \"SAMEORIGIN\"" "$securityConf"
safeAdd "   Header set X-Content-Type-Options: \"nosniff\"" "$securityConf"
safeAdd "   Header set X-XSS-Protection: \"1; mode=block\"" "$securityConf"
safeAdd "   Header set Content-Security-Policy: \"default-src 'self';\"" "$securityConf"
safeAdd "</IfModule>" "$securityConf"

# Firewall configuration
echo "[*] Enabling firewall rules (UFW)"

# Enables port 80 and 443 so disable either one if not required. Use Apache Secure if we don't need 443
ufw allow "Apache Full" || true

# Safety Check
echo "[*] Verifying configuration syntax..."
a2enmod headers
if apache2ctl -t; then
    echo "[✅] Syntax OK. Restarting Apache..."
    systemctl restart apache2
else
    echo "[❌] ERROR: Syntax check failed. Run 'apache2ctl -t' to see why."
    exit 1
fi