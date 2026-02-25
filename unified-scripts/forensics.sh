#!/usr/bin/env -S /usr/bin/bash --noprofile --norc
#
# Environment Setup
#
# Source alias-masking functions for security & convenience
. .allrc
#
# The Regex to compare against for potential suspicious scripts
suspicious_filter="(\bcurl\b|\bwget\b|\bbase64\b|\bchpasswd\b|\bnetcat\b|\bln\b|\bnc\b)"
#
# Locations to scan for binaries which aren't owned by an APT package
paths=(
	/bin
	/sbin
	/usr/bin
	/usr/sbin
	/usr/local/bin
)
#
# Packages used for forensics
scanner_pkgs=(
	debsums
	lynis
	clamav
	clamav-daemon
	clamdscan
	chkrootkit
	rkhunter
)
#
# Packages used to build wpscan (wordpress-scan)
wordpress_scan_deps=(
	ruby-full
	build-essential
	libcurl4-openssl-dev
)





#
# Software Vulnerabilities
#
# Wordpress Scanning
if confirm "Is there a webserver and does it use Wordpress"; then
	for dummy in "loop"; do
		# Install Ruby and build tools
		secure_install "${wordpress_scan_deps[@]}" || break
		#
		# Install WPScan as a system tool
		gem install wpscan
		#
		# Remove building dependencies
		apt-get remove --purge -y "${wordpress_scan_deps[@]}"
		apt-get autoremove --purge
		#
		# Run the scan
		read -rp "What port is the webserver with Wordpress on?: " port
		[[ $port =~ $numberCheck ]] &&\
			wpscan --url "http://127.0.0.1:$port" --enumerate p |\
			tee -a "$log_dir/wordpress-vulns-$suffix"
	done
fi
#
# Log open ports
ss -tulpn | grep -v "127.0.0.1" | tee -a "$log_dir/open-ports-$suffix"
#
# Scan for Malicious PAM Hooks
grep -r "pam_exec.so" /etc/pam.d/ | tee -a "$log_dir/possible-pam-hooks-$suffix"




#
# File Permission/Content Auditing
#
# Log world-writable files and directories which lack a sticky-bit and aren't one of the 3 usual directories
echo "🚧: Scanning for world-writale files..."
find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \)\
	-not -path "/tmp*" -not -path "/var/tmp*" -not -path "/dev/shm*" |\
	tee -a "$log_dir/world-writables-$suffix"
#
# Log world-readable files
echo "🚧: Scanning for world-readable files..."
find / -xdev -type f -perm -o+r\
	-not -path "/tmp/*" -not -path "/var/tmp/*" -not -path "/dev/shm/*" 2>/dev/null |\
	tee -a "$log_dir/world-readable-files-$suffix"
#
# Scan for media files in home directories
echo "🚧: Scanning for media files in home directories..."
find /home -xdev -type f -exec file --mime-type {} + |\
	grep -iE 'audio/|video/' |\
	tee -a "$log_dir/media-files-$suffix"
#
# Log SUID binaries
echo "🚧: Scanning for SUID binaries..."
find / -xdev -type f -perm -4000 -ls 2>/dev/null |\
	tee -a "$log_dir/suid-binaries-$suffix"
#
# Log SGID binaries
echo "🚧: Scanning for SGID binaries..."
find / -xdev -type f -perm -2000 -ls 2>/dev/null |\
	tee -a "$log_dir/sgid-binaries-$suffix"
#
# Scans files for keywords indicative of exfiltration or malicious intent
echo "🚧: Scanning for suspicious scripts..."
find / -xdev -type f -print0 2>/dev/null |\
	xargs -0 file |\
	grep -E "(shell script|python)" |\
	cut -d: -f1 |\
	xargs grep -lE "$suspicious_filter" |\
	tee -a "$log_dir/suspect-scripts-$suffix"





#
# Filesystem Integrity Auditing
#
# Install the scanning tools
echo "🚧: Installing required tools..."
secure_install "${scanner_pkgs[@]}" || exit 6
#
# ClamAV malware scan
echo "⚠️: Really CPU, RAM and I/O intensive. May take a *WHILE*."
if confirm "Use ClamAV to scan for viruses"; then
	systemctl unmask clamav-daemon
	systemctl enable --now clamav-daemon
	clamdscan / --multiscan --fdpass --exclude-dir=/sys --exclude-dir=/proc --exclude-dir=/dev -il "$log_dir/clamscan-audit-$suffix"
fi
#
# Chkrootkit rootkit scan
echo "🚧: Scanning for rootkits via chkrootkit..."
chkrootkit | tee -a "$log_dir/chkrootkit-audit-$suffix"
#
# DebSums binary integrity check
echo "🚧: Scanning for suspicious binaries via debsums..."
debsums -s | tee -a "$log_dir/integrity-fails-$suffix"
#
# Unidentified binary finder
echo "🚧: Scanning for binaries not recognized by APT..."
for dir in "${PATHS[@]}"; do
	if [[ -d "$dir" ]]; then
		for path in "$dir"/*; do
			[ -f "$path" ] &&\
				dpkg-query -S "$path" >/dev/null 2>&1 ||\
				echo "$path" |\
				tee -a "$log_dir/binaries-not-owned-by-apt-$suffix"
		done
	fi
done
#
# Lynis System Audit
echo "🚧: Running lynis audit..."
lynis audit system | tee -a "$log_dir/lynis-audit-$suffix"