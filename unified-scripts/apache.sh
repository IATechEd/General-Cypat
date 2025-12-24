#!/bin/bash

APACHE_CONF="/etc/apache2/apache2.conf"
SECURITY_CONF="/etc/apache2/conf-enabled/security.conf"

#Function to safely add lines
safe_add() {
    local line="$1"
    local file="$2"
    grep -qF -- "$line" "$file" || echo "$line" >> "$file"
}

echo "[*] Hardening Apache (Module Conflict Fixes)..."

#Comment out Indexing commands in ALL config files 
#This prevents the "Invalid command IndexIgnore" error
echo "[*] Cleaning up orphaned Indexing commands..."
find /etc/apache2 -type f -name "*.conf" -exec sed -i 's/^\s*IndexIgnore/# IndexIgnore/g' {} +
find /etc/apache2 -type f -name "*.conf" -exec sed -i 's/^\s*IndexOptions/# IndexOptions/g' {} +

#Fix the "Options" error in main config
sed -i 's/^.*Options.*Indexes.*$/\tOptions None/g' "$APACHE_CONF"

#Disable risky modules (added -f to skip the "Yes, do as I say" prompt)
echo "[*] Disabling modules..."
a2dismod -f -q autoindex status info

#Hide Version Info
sed -i 's/^ServerTokens.*/ServerTokens Prod/' "$SECURITY_CONF"
sed -i 's/^ServerSignature.*/ServerSignature Off/' "$SECURITY_CONF"

#Standardizes the /var/www/ block to 'Options None' and 'AllowOverride None'
echo "[*] Hardening Directory blocks..."
sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$APACHE_CONF"
sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$APACHE_CONF"
sed -i '/<Directory \/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$APACHE_CONF"
sed -i '/<Directory \/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$APACHE_CONF"

#Header configuration
echo "[*] Adding Security Headers..."
safe_add "<IfModule mod_headers.c>" "$SECURITY_CONF"
safe_add "  Header set X-Frame-Options: \"SAMEORIGIN\"" "$SECURITY_CONF"
safe_add "  Header set X-Content-Type-Options: \"nosniff\"" "$SECURITY_CONF"
safe_add "  Header set X-XSS-Protection: \"1; mode=block\"" "$SECURITY_CONF"
safe_add "  Header set Content-Security-Policy: \"default-src 'self';\"" "$SECURITY_CONF"
safe_add "</IfModule>" "$SECURITY_CONF"

#Firewall configuration
echo "[*] Enabling firewall rules (UFW)"
ufw allow "Apache Full" || true #this will enable port 80 and 443 so disable either one if not required. use Apache Secure if we dont want 443

#Safety Check
echo "[*] Verifying configuration syntax..."
a2enmod headers
if apache2ctl -t; then
    echo "[✅] Syntax OK. Restarting Apache..."
    systemctl restart apache2
else
    echo "[❌] ERROR: Syntax check failed. Run 'apache2ctl -t' to see why."
    exit 1
fi