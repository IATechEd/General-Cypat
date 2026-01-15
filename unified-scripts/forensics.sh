#!/bin/bash
#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
"source" ./dealias.sh
#
# The Regex to compare against for potential suspicious scripts
flaggedRegex="(\bcurl\b|\bwget\b|\bbase64\b|\bchpasswd\b|\bnetcat\b|\bln\b|\bnc\b)"
#
# Locations to scan for binaries which aren't owned by an APT package
PATHS=(
	/bin
	/sbin
	/usr/bin
	/usr/sbin
	/usr/local/bin
)
#
# Packages used for forensics
scanPkgs=(
	debsums
	lynis
	clamav
	chkrootkit
	rkhunter
)





#
# Software Vulnerabilities
#
# Wordpress Scanning
if confirm "Is there a webserver and does it use Wordpress"; then
	# Install Ruby and dev tools
	secInstall wordpress ruby-full build-essential libcurl4-openssl-dev -y
	#
	# Install WPScan as a system tool
	gem install wpscan
	#
	# Remove building dependencies
	apt-get remove build-essential libcurl4-openssl-dev -y
	apt-get autoremove
	#
	# Run the scan
	read -rp "What port is the webserver with Wordpress on?: " port
	wpscan --url "http://127.0.0.1:$port" --enumerate p |\
		tee "$logDir/wordpress-vulns.txt"
fi
#
# Log open ports
ss -tulpn | grep -v "127.0.0.1" |\
	tee "$logDir/open-ports.txt"
#
# Scan for Malicious PAM Hooks
grep -r "pam_exec.so" /etc/pam.d/ |\
	tee "$logDir/possible-pam-hooks.txt"
#
# Lynis System Audit
lynis audit system |\
	tee "$logDir/lynis-audit.txt"





#
# File Permission/Content Auditing
#
# Log world-writable files and directories which lack a sticky-bit and aren't one of the 3 usual directories
find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \) \
	-not -path "/tmp*" -not -path "/var/tmp*" -not -path "/dev/shm*" \
	>"$logDir/world-writables.txt"
#
# Log world-readable files
find / -xdev -type f -perm -o+r \
	-not -path "/tmp/*" -not -path "/var/tmp/*" -not -path "/dev/shm/*" 2>/dev/null \
	>"$logDir/world-readable-files.txt"
#
# Scan for media files in home directories
find /home -xdev -type f -exec file --mime-type {} + |\
	grep -iE 'audio/|video/' |\
	tee "$logDir/media-files.txt"
#
# Log SUID binaries
find / -xdev -type f -perm -4000 -ls 2>/dev/null |\
	tee "$logDir/suid-binaries.txt"
#
# Log SGID binaries
find / -xdev -type f -perm -2000 -ls 2>/dev/null |\
	tee "$logDir/sgid-binaries.txt"
#
# Scans files for keywords indicative of exfiltration or malicious intent
find / -xdev -type f -print0 2>/dev/null |\
	xargs -0 file |\
	grep "\bscript\b" |\
	cut -d: -f1 |\
	xargs grep -lE "$flaggedRegex" >>"$logDir/suspect-scripts.txt"





#
# Filesystem Integrity Auditing
#
# Install the scanning tools
for pkg in "${scanPkgs[@]}"; do
	secInstall "$pkg"
done
#
# ClamAV malware scan
clamscan / -ior |\
	tee "$logDir/clamscan-audit.txt"
#
# Chkrootkit rootkit scan
chkrootkit |\
	tee "$logDir/chkrootkit-audit.txt"
#
# DebSums binary integrity check
debsums -s 2>&1 |\
	tee "$logDir/integrity-fails.txt"
#
# Unidentified binary finder
echo "🚧: Scanning for binaries not recognized by APT..."
for dir in "${PATHS[@]}"; do
	if [ -d "$dir" ]; then
		for file in "$dir"/*; do
			# Skip if it's a directory
			[ -d "$file" ] && continue
			#
			# Search the dpkg database for the file
			dpkg-query -S "$file" 2>/dev/null |\
				tee -a "$logDir/binaries-not-owned-by-apt.txt"
		done
	fi
done