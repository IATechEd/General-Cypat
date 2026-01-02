#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
'source' ./dealias.sh
#
# Source important environment variables
source ./vars.sh
#
# Verify permissions & Shell type
permissionCheck
shellCheck





#
# Forensics & System Auditing
#
# Provide a small note and pause for user to read
clear
echo "
	ℹ️: Starting collection of forensics data...
	ℹ️: Review these reports thoroughly for signs of compromise.
" && pause
#
# Log open ports
ss -tulpn | grep -v "127.0.0.1" | tee "$logDir/open-ports.txt"
#
# Log world-writable files
find / -xdev -type f -perm -o+w -not -path "/tmp/*" 2>/dev/null > "$logDir/world-writable-files.txt"
#
# Log world-readable files
find / -xdev -type f -perm -o+r -not -path "/tmp/*" 2>/dev/null > "$logDir/world-readable-files.txt"
#
# Log SUID binaries
find / -xdev -type f -perm -4000 -ls 2>/dev/null | tee "$logDir/suid-binaries.txt"
#
# Scan for Malicious PAM Hooks
grep -r "pam_exec.so" /etc/pam.d/ | tee "$logDir/possible-pam-hooks.txt"
#
# Scan for Unexpected Media Files
find /home -xdev -type f -exec file --mime-type {} + | grep -iE 'audio/|video/' | tee "$logDir/media-files.txt"
#
# Scans files for keywords indicative of exfiltration or malicious intent
find / -xdev -type f 2>/dev/null | xargs file | grep "\bscript\b" | cut -d: -f1 | xargs grep -lE "$flaggedRegex" >> "$logDir/suspect-scripts.txt"
#
# Lynis System Audit
lynis audit system | tee "$logDir/lynis-audit.txt"
#
# ClamAV Malware Scan
clamscan / -ior | tee "$logDir/clamscan-audit.txt"
#
# Chkrootkit Rootkit Scan
chkrootkit | tee "$logDir/chkrootkit-audit.txt"
#
# DebSums Integrity Scan
debsums -s 2>&1 | tee "$logDir/integrity-fails.txt"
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
    wpscan --url "http://127.0.0.1:$port" --enumerate p | tee "$logDir/wordpress-vulns.txt"
fi