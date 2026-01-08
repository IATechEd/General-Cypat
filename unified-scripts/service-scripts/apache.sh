#!/bin/bash
#
# Setup
#
"source" ../dealias.sh
apacheMainConf="/etc/apache2/apache2.conf"
apacheHardeningConf="/etc/apache2/conf-enabled/99-security.conf"
touch "$apacheHardeningConf" # Confirm existence of drop-in configuration file
#
# Append a configuration if the configuration doesn't already exist; otherwise skip.
safeAdd() { grep -qF -- "$1" "$file" || echo "$1" >> "$apacheMainConf"; }
#
# Verify permissions & Shell type
envCheck





#
# Service Hardening
#
# Comment out Indexing commands in ALL config files (prevents the "Invalid command IndexIgnore" error)
echo "
    🚧: Hardening Apache...
    🚧: Cleaning up orphaned indexing commands...
"
find /etc/apache2 -type f -name "*.conf" -exec sed -i "s/^\s*IndexIgnore/# IndexIgnore/g" {} +
find /etc/apache2 -type f -name "*.conf" -exec sed -i "s/^\s*IndexOptions/# IndexOptions/g" {} +
#
# Fix the "Options" error in main config
sed -i 's/^.*Options.*Indexes.*$/\tOptions None/g'
#
# Disable risky modules (no confirmation)
echo "🚧: Disabling risky modules..."
a2dismod -fq autoindex status info
#
# Hide Version Info
safeAdd "ServerTokens Prod"
safeAdd "ServerSignature Off"
#
# Standardizes the /var/www/ block to "Options None" and "AllowOverride None"
echo "🚧: Hardening Directory blocks..."
sed -i '/<Directory[[:space:]]\+\/var\/www\/>/,/<\/Directory>/{
    s/^[[:space:]]*Options.*/\tOptions None/
    s/^[[:space:]]*AllowOverride.*/\tAllowOverride None/
}'
# sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/Options.*/\tOptions None/'
# sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/'
# sed -i '/<Directory \/>/,/<\/Directory>/ s/Options.*/\tOptions None/'
# sed -i '/<Directory \/>/,/<\/Directory>/ s/AllowOverride.*/\tAllowOverride None/'
#
# Header Configuration
echo "🚧: Adding Security Headers..."
safeAdd "<IfModule mod_headers.c>"
safeAdd '   Header always set X-Frame-Options "SAMEORIGIN"'
safeAdd '   Header always set X-Content-Type-Options "nosniff"'
safeAdd '   Header always set X-XSS-Protection "1; mode=block"'
safeAdd '   Header always set Content-Security-Policy "default-src '\''self'\'';"'
safeAdd "</IfModule>"





#
# Configuration Validation
#
echo "🚧: Verifying configuration syntax..."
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





#
# UFW Exemption
#
# Whitelist the universal HTTP port
echo "ℹ️: Space-seperated inputs required (i.e. 80 8080 4320)"
read -rp "What port(s) does your webserver use? (Enter nothing for defaults): " ports
for port in $ports; do
    if [[ $port =~ $numRegex ]]; then
        ufw allow in "$port"/tcp && echo "✅: Exempting port ($port/tcp)"
    else
        echo "❌: Erroneous input (at \"$port\") so exempting default web server port (80/tcp)."
        ufw allow in 80/tcp
        continue
    fi
done





#
# Exit
#
echo "✅: Nginx hardening finished."
exit 0