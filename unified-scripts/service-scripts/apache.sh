#!/bin/bash
#
# Setup
#
"source" ../dealias.sh
apacheMainConf="/etc/apache2/apache2.conf"
apacheHardeningConf="/etc/apache2/conf-enabled/99-security.conf"
touch "$apacheHardeningConf" # Confirm existence of drop-in configuration file
#
# Verify permissions & Shell type
permissionCheck
shellCheck
#
# Append a configuration if the configuration doesn't already exist; otherwise skip.
safeAdd() {
    local line="$1"
    local file="$2"
    grep -qF -- "$line" "$file" || echo "$line" >> "$file"
}





#
# Service Hardening
#
# Comment out Indexing commands in ALL config files (prevents the "Invalid command IndexIgnore" error)
echo "
    🚧: Hardening Apache...
    🚧: Cleaning up orphaned indexing commands...
"
find /etc/apache2 -type f -name "*.conf" -exec sed -i 's/^\s*IndexIgnore/# IndexIgnore/g' {} +
find /etc/apache2 -type f -name "*.conf" -exec sed -i 's/^\s*IndexOptions/# IndexOptions/g' {} +
#
# Fix the "Options" error in main config
sed -i 's/^.*Options.*Indexes.*$/\tOptions None/g' "$apacheMainConf"
#
# Disable risky modules (no confirmation)
echo "🚧: Disabling risky modules..."
a2dismod -fq autoindex status info
#
# Hide Version Info
safeAdd "ServerTokens Prod" "$apacheHardeningConf"
safeAdd "ServerSignature Off" "$apacheHardeningConf"
#
# Standardizes the /var/www/ block to "Options None" and "AllowOverride None"
echo "🚧: Hardening Directory blocks..."
sed -i '/<Directory[[:space:]]\+\/var\/www\/>/,/<\/Directory>/{
    s/^[[:space:]]*Options.*/\tOptions None/
    s/^[[:space:]]*AllowOverride.*/\tAllowOverride None/
}' "$apacheMainConf"
# sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$apacheMainConf"
# sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$apacheMainConf"
# sed -i '/<Directory \/>/,/<\/Directory>/ s/Options.*/\tOptions None/' "$apacheMainConf"
# sed -i '/<Directory \/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/' "$apacheMainConf"
#
# Header Configuration
echo "🚧: Adding Security Headers..."
safeAdd "<IfModule mod_headers.c>" "$apacheHardeningConf"
safeAdd '   Header always set X-Frame-Options "SAMEORIGIN"' "$apacheHardeningConf"
safeAdd '   Header always set X-Content-Type-Options "nosniff"' "$apacheHardeningConf"
safeAdd '   Header always set X-XSS-Protection "1; mode=block"' "$apacheHardeningConf"
safeAdd '   Header always set Content-Security-Policy "default-src '\''self'\'';"' "$apacheHardeningConf"
safeAdd "</IfModule>" "$apacheHardeningConf"





# Configuration Validation
echo "ℹ🚧: Verifying configuration syntax..."
a2enmod headers
if apache2ctl -t; then
    echo "
        ✅: Syntax OK
        🚧: Restarting Apache...
    "
    systemctl restart apache2
else
    echo "
        ❌: Syntax check failed
        ℹ️: Run \"apache2ctl -t\" to see why.
    "
    exit 1
fi





# Firewall Configuration
# Enables port 80, 443 and 8080
echo "ℹ️: Enabling firewall rules (UFW)..."
ufw allow 80/tcp || true
if confirm "Are we using port 443?"; then
    ufw allow 443/tcp || true
fi
if confirm "Are we using port 8080?"; then
    ufw allow 8080/tcp || true
fi