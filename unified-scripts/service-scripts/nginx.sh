#!/bin/bash
#
# Setup
#
# Script variables
"source" ../dealias.sh
nginxConfig="/etc/nginx/nginx.conf"
defaultWebsite="/etc/nginx/sites-available/default"
backupDir="/etc/nginx/backup"
hardeningSnippets="/etc/nginx/snippets/security-headers.conf"
hardeningGlobal="/etc/nginx/conf.d/99-hardening.conf"
#
# End script on error, error if called missing variable, error if part of pipeline errors.
set -euo pipefail
#
# Make/ensure existence of backup dir
mkdir -p "$backupDir"
#
# Permission & Shell check
envCheck





#
# Nginx Setup
#
# Ensure Nginx is installed
echo "🚧: Refreshing Nginx..."
secInstall nginx && echo "✅: Force installed/reinstalled Nginx"
#
# Enable Nginx, but dont start because we will restart after validating it
systemctl enable nginx
systemctl stop nginx
#
# Backup existing Nginx configurations
echo "🚧: Backing up current Nginx configurations"
cp -p "$nginxConfig" "$backupDir/nginx.conf"
if [[ -f "$defaultWebsite" ]]; then
	cp -p "$defaultWebsite" "$backupDir/default"
fi
echo "ℹ️: Configuration backups are saved under ($backupDir)."
#
# Add Secure Headers to out-going requests
echo "🚧: Writing security header Nginx snippet to config file..."
mkdir -p /etc/nginx/snippets
cat "./general-confs/security-headers.conf" > "$hardeningSnippets"
#
# General Reduction of info leak
echo "🚧: Writing global hardening config..."
cat "./general-confs/99-hardening.conf" > "$hardeningGlobal"
#
# Ensures it contains the conf.d include
echo "🚧: Ensuring nginx.conf includes /etc/nginx/conf.d/*.conf and snippets are used"
if ! grep -qE 'include\s+/etc/nginx/conf\.d/\*\.conf;' "$nginxConfig"; then
	# Insert inside the http {} block right after it opens
	sed -i '0,/http\s*{/s/http\s*{/http {\n\tinclude \/etc\/nginx\/conf.d\/\*\.conf;/' "$nginxConfig"
fi
#
# Update the ./general-confs/default file with what is appropriate with your scenario
echo "🚧: Replacing default site with secure defaults..."
cat ./general-confs/default > /etc/nginx/sites-available/default

#Making sure settings in 99-hardening don't overlap with settings in nginx.conf
sed -i '/server_tokens/d' $nginxConfig
sed -i '/client_body_buffer_size/d' $nginxConfig
sed -i '/client_header_buffer_size/d' $nginxConfig
sed -i '/client_max_body_size/d' $nginxConfig
sed -i '/large_client_header_buffers/d' $nginxConfig
sed -i '/ssl_protocols/d' $nginxConfig
sed -i '/ssl_prefer_server_ciphers/d' $nginxConfig
sed -i '/ssl_session_cache/d' $nginxConfig





#
# Configuration Validation
#
echo "🚧: Testing Nginx configuration"
if nginx -t; then
	echo "✅: Nginx config is OK."
	systemctl restart nginx
else
	echo -e "
		❌: Nginx config test failed.
		🚧: Reverting to backups...
	"
	cp -p "$backupDir/nginx.conf" "$nginxConfig"
	if [[ -f "$backupDir/default" ]]; then
		cp -p "$backupDir/default" "$defaultWebsite"
	fi
	exit 1
fi





#
# UFW Exemption
#
# Whitelist the universal HTTP port
echo "🚧: Adding UFW exception for default HTTP port"
read -rp "What port(s) does your webserver use? (Type nothing for default to 80): " ports
if [[ -n "${ports:-}" ]]; then
	for port in $ports; do
	    ufw allow in $port/tcp
	done
else
	ufw allow in 80/tcp
fi





#
# Exit
#
echo "✅: Nginx hardening finished."
exit 0