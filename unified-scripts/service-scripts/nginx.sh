#!/usr/bin/env -S /usr/bin/bash --noprofile --norc
#
# Setup
#
# Script variables
. ../.allrc
nginx_main_config="/etc/nginx/nginx.conf"
default_page="/etc/nginx/sites-available/default"
backup_dir="/etc/nginx/backup"
hardening_snippets="/etc/nginx/snippets/security-headers.conf"
general_hardening="/etc/nginx/conf.d/99-hardening.conf"
#
# End script on error, error if called missing variable, error if part of pipeline errors.
set -euo pipefail
#
# Make/ensure existence of backup dir
mkdir -p "$backup_dir"





#
# Nginx Setup
#
# Ensure Nginx is installed but keep it off until configurations are finished.
echo "🚧: Refreshing Nginx..."
chainer\
	"secure_install nginx"\
	"systemctl unmask nginx"\
	"systemctl enable nginx"\
	"systemctl stop nginx" ||\
	exit 8
#
# Backup existing Nginx configurations
chainer\
	"cp -p '$nginx_main_config' '$backup_dir/nginx.conf'"\
	"cp -p '$default_page' '$backup_dir/default'"\
	"echo 'ℹ️: Configuration backups are saved under ($backup_dir).'"
#
# Add secure headers to outgoing requests
mkdir -p /etc/nginx/snippets
install -m 0640 -u root -g root ./general-confs/nginx-headers.conf "$hardening_snippets"
#
# General reduction of information leakage
install -m 0640 -u root -g root ./general-confs/99-hardening.conf "$general_hardening"
#
# Ensures it contains the conf.d include
if ! grep -qE 'include\s+/etc/nginx/conf\.d/\*\.conf;' "$nginx_main_config"; then
	# Insert inside the http {} block right after it opens
	sed -i~ '0,/http\s*{/s/http\s*{/http {\n\tinclude \/etc\/nginx\/conf.d\/\*\.conf;/' "$nginx_main_config"
fi
#
# Update the general-confs/default file with what is appropriate with your scenario
echo "🚧: Replacing default site with secure defaults..."
cat general-confs/default >/etc/nginx/sites-available/default
#
# Remove overlapping configuration values from nginx.conf
sed -i '/server_tokens/d' $nginx_main_config
sed -i '/client_body_buffer_size/d' $nginx_main_config
sed -i '/client_header_buffer_size/d' $nginx_main_config
sed -i '/client_max_body_size/d' $nginx_main_config
sed -i '/large_client_header_buffers/d' $nginx_main_config
sed -i '/ssl_protocols/d' $nginx_main_config
sed -i '/ssl_prefer_server_ciphers/d' $nginx_main_config
sed -i '/ssl_session_cache/d' $nginx_main_config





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
	cp -p "$backup_dir/nginx.conf" "$nginx_main_config"
	cp -p "$backup_dir/default" "$default_page"
	exit 1
fi





#
# UFW Exemption
#
# Whitelist the universal HTTP port
echo "🚧: Adding UFW exception for default HTTP port"
read -rp "What port(s) does your webserver use? (Type nothing for default to 80): " ports
if [[ -n "${ports:-}" ]]; then
	for port in "$ports"; do
		ufw allow in "$port/tcp"
	done
else
	ufw allow in 80/tcp
fi





#
# Exit
#
clear
exit 0