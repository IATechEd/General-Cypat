#!/bin/bash
#
# Environment Setup
#
# Source alias-masking functions for security & convenience
"source" ./.allrc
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
    clamav-daemon
    chkrootkit
    rkhunter
)
#
# Packages used to build wpscan (wordpress-scan)
wpscanPkgs=(
    ruby-full
    build-essential
    libcurl4-openssl-dev
)





#
# Software Vulnerabilities
#
# Wordpress Scanning
if confirm "Is there a webserver and does it use Wordpress"; then
    # Install Ruby and dev tools
    for pkg in "${wpscanPkgs[@]}"; do
        secInstall "$pkg" || exit 6
    done
    #
    # Install WPScan as a system tool
    gem install wpscan
    #
    # Remove building dependencies
    for pkg in "${wpscanPkgs[@]}"; do
        apt-get remove --purge -y "$pkg"
    done
    apt-get autoremove
    #
    # Run the scan
    read -rp "What port is the webserver with Wordpress on?: " port
    chainer \
    "[ $port =~ $numberCheck ]"\
    "wpscan --url http://127.0.0.1:$port --enumerate p >$logDir/wordpress-vulns-$suffix"
fi
#
# Log open ports
ss -tulpn | grep -v "127.0.0.1" >"$logDir/open-ports-$suffix"
#
# Scan for Malicious PAM Hooks
grep -r "pam_exec.so" /etc/pam.d/ >"$logDir/possible-pam-hooks-$suffix"
#
# Lynis System Audit
lynis audit system >"$logDir/lynis-audit-$suffix"





#
# File Permission/Content Auditing
#
# Log world-writable files and directories which lack a sticky-bit and aren't one of the 3 usual directories
echo "🚧: Scanning for world-writale files..."
find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \)\
-not -path "/tmp*" -not -path "/var/tmp*" -not -path "/dev/shm*"\
>"$logDir/world-writables-$suffix"
#
# Log world-readable files
echo "🚧: Scanning for world-readable files..."
find / -xdev -type f -perm -o+r\
-not -path "/tmp/*" -not -path "/var/tmp/*" -not -path "/dev/shm/*" 2>/dev/null\
>"$logDir/world-readable-files-$suffix"
#
# Scan for media files in home directories
echo "🚧: Scanning for media files in home directories..."
find /home -xdev -type f -exec file --mime-type {} + |\
grep -iE 'audio/|video/'\
>"$logDir/media-files-$suffix"
#
# Log SUID binaries
echo "🚧: Scanning for SUID binaries..."
find / -xdev -type f -perm -4000 -ls 2>/dev/null\
>"$logDir/suid-binaries-$suffix"
#
# Log SGID binaries
echo "🚧: Scanning for SGID binaries..."
find / -xdev -type f -perm -2000 -ls 2>/dev/null\
>"$logDir/sgid-binaries-$suffix"
#
# Scans files for keywords indicative of exfiltration or malicious intent
echo "🚧: Scanning for suspicious scripts..."
find / -xdev -type f -print0 2>/dev/null |\
xargs -0 file |\
grep -E "(shell script|python)" |\
cut -d: -f1 |\
xargs grep -lE "$flaggedRegex"\
>"$logDir/suspect-scripts-$suffix"





#
# Filesystem Integrity Auditing
#
# Install the scanning tools
echo "🚧: Installing required tools..."
for pkg in "${scanPkgs[@]}"; do
    secInstall "$pkg" || exit 6
done
#
# ClamAV malware scan
echo "⚠️: Really CPU, RAM and I/O intensive. May take a *WHILE*."
if confirm "Use ClamAV to scan for viruses?"; then
    clamdscan / --multiscan --fdpass -il "$logDir/clamscan-audit-$suffix"
fi
#
# Chkrootkit rootkit scan
echo "🚧: Scanning for rootkits via chkrootkit..."
chkrootkit >"$logDir/chkrootkit-audit-$suffix"
#
# DebSums binary integrity check
echo "🚧: Scanning for suspicious binaries via debsums..."
debsums -s >"$logDir/integrity-fails-$suffix"
#
# Unidentified binary finder
echo "🚧: Scanning for binaries not recognized by APT..."
for dir in "${PATHS[@]}"; do
    if [ -d "$dir" ]; then
        for path in "$dir"/*; do
            chainer\
            "[ -f $path ]"\
            "dpkg-query -S $path >/dev/null 2>&1 || echo $path >> $logDir/binaries-not-owned-by-apt-$suffix"
        done
    fi
done