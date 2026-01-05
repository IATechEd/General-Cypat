#!/bin/bash
'source' ../dealias.sh

apacheMainConf="/etc/apache2/apache2.conf"
apacheHardeningConf="/etc/apache2/conf-enabled/99-security.conf"
touch "$apacheHardeningConf" #ensures it exists before sed/safeAdd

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
sed -i 's/^.*Options.*Indexes.*$/\tOptions None/g' "$apacheMainConf"

# Disable risky modules (no confirmation)
echo "[*] Disabling risky modules..."
a2dismod -fq autoindex status info

# Hide Version Info
safeAdd "ServerTokens Prod" "$apacheHardeningConf"
safeAdd "ServerSignature Off" "$apacheHardeningConf"

# Standardizes the /var/www/ block to "Options None" and "AllowOverride None"
echo "[*] Hardening Directory blocks..."
sed -i '/<Directory[[:space:]]\+\/var\/www\/>/,/<\/Directory>/{
    s/^[[:space:]]*Options.*/\tOptions None/
    s/^[[:space:]]*AllowOverride.*/\tAllowOverride None/
}' "$apacheMainConf"
# sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$apacheMainConf"
# sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$apacheMainConf"
# sed -i '/<Directory \/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$apacheMainConf"
# sed -i '/<Directory \/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$apacheMainConf"

# Header Configuration
echo "[*] Adding Security Headers..."
safeAdd "<IfModule mod_headers.c>" "$apacheHardeningConf"
safeAdd '   Header always set X-Frame-Options "SAMEORIGIN"' "$apacheHardeningConf"
safeAdd '   Header always set X-Content-Type-Options "nosniff"' "$apacheHardeningConf"
safeAdd '   Header always set X-XSS-Protection "1; mode=block"' "$apacheHardeningConf"
safeAdd '   Header always set Content-Security-Policy "default-src '\''self'\'';"' "$apacheHardeningConf"
safeAdd "</IfModule>" "$apacheHardeningConf"

# Firewall Configuration
echo "[*] Enabling firewall rules (UFW)"

# Enables port 80 and 443 so disable either one if not required. Use Apache Secure if we don't need 443
if confirm "Are we using port 443 twin?"; then
    ufw allow "Apache Full" || ufw allow "WWW Full" || true
else
    ufw allow "Apache Secure" || ufw allow "WWW Secure" || true
fi


# Configuration Validation
echo "[*] Verifying configuration syntax..."
a2enmod headers
if apache2ctl -t; then
    echo "[✅] Syntax OK. Restarting Apache..."
    systemctl restart apache2
else
    echo "[❌] ERROR: Syntax check failed. Run 'apache2ctl -t' to see why."
    exit 1
fi