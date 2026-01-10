#!/bin/bash
#
# Variables
#
# Change working directory to the source of the script
[ "$(dirname "${BASH_SOURCE[0]}")" != "." ] && cd "$(dirname "${BASH_SOURCE[0]}")" || exit 5
#
# Make a pipeline's exit code the exit code of the last failed command of the pipelines
set -o pipefail
#
# Define the settings to update
loginDefConfigs=("PASS_MAX_DAYS 90" "PASS_MIN_DAYS 7" "PASS_WARN_AGE 14" "ENCRYPT_METHOD SHA512")
#
# Directory to send logs to
logDir="$(pwd)/logs/$(date +%Y.%m.%d-%H.%M.%S)"
mkdir -p "$logDir"
#
# Packages to install
pkgs=(
    debconf
    libpam-modules
    debsums
	bat
	unattended-upgrades
	sudo
	ufw
	rsyslog
	systemd
	needrestart
	lynis
	libpam-pwquality
	sed
	nano
	clamav
	chkrootkit
	rkhunter
	nikto
	auditd
	bash
	coreutils
	ca-certificates
	file
)
#
# Packages used for recon/pen-testing which may not be needed
reconPkgs=(
    doona
	xprobe
	arp-scan
	wireshark
	wireshark-qt
	tcpdump
	ettercap
	gvm
	bettercap
	macchanger
	openvas
	burpsuite
	sqlmap
	nikto
	ffuf
	dirb
	dirbuster
	feroxbuster
	netdiscover
	masscan
	johntheripper
	john
	hashcat
	hydra
	cewl
	crunch
	metasploit-framework
	armitage
	beef-xss
	beef-xss-framework
	searchsploit
	powersploit
	powershell-empire
	aircrack-ng
	kismet
	reaver
)
#
# Packages which have been superceded and should be replaced/removed
insecPkgs=(
    telnetd-ssl
	inetutils-telnetd
	rlogind
	rsh-server
	rsh-client
	rexecd
	rbootd
	rstatd
	rusersd
	rwalld
	rexd
	finger
	netcat-openbsd
	tftpd
	tftpd-hpa
	snmp
	routed
	pppd
	identd
	sendmail
	inn
	ypbind
	ypserv
)
#
# Services which have been superceded and should be disabled
insecureServices=(
    telnet
	rlogind
	rshd
	rcmd
	rexecd
	rbootd
	rquotad
	rstatd
	rusersd
	rwalld
	rexd
	fingerd
	tftpd
	snmp
	netcat
	nc
)
#
# Files to create to ensure programs run as expected
placeholderConfigFiles=(
	/etc/ufw/before.rules
	/etc/ufw/before6.rules
	/etc/ufw/after.rules
	/etc/ufw/after6.rules
	/etc/ufw/user.rules
	/etc/ufw/user6.rules
	/etc/ssh/sshd_config
	/etc/rsyslog.conf
	/etc/systemd/journald.conf
	/etc/audit/auditd.conf
	/etc/audit/rules.d/audit.rules
	/etc/sudoers
	/etc/pam.d/common-password
)
#
# The ID to count down from for each demoted/changed UID/GID
tempID=99999
#
# The Regex to compare against for potential suspicious scripts
flaggedRegex="(\bcurl\b|\bwget\b|\bbase64\b|\bchpasswd\b|\bnetcat\b|\bln\b|\bnc\b|(\b|/)bash\b|(\b|/)sh\b)"
#
# The file to post kernel-hardening parameters to
sysctlConf="/etc/sysctl.d/99-security.conf"
#
# All the users on the system
allUsers=$(getent passwd | awk -F: '{ print $1 }')
#
# All services on the system
services=("$(TERM=dumb systemctl list-unit-files --type=service --state=enabled --no-legend --plain | awk -F" " '{ print $1 }')")
#
# A summary provided to the user at the end of the runtime of the script informing them of where to look for more info
exitSummary="
    ################################################################################
    ## 🏁 Script Finished Gracefully!
    ##
    ## Please review all generated audit reports for any remaining issues:
    ## Check for misplaced/suspicious files:
    ## $logDir/immutable-files.txt
    ## $logDir/append-only-files.txt
    ## $logDir/media-files.txt
    ## $logDir/suspect-scripts.txt
    ##
    ## Check for bad binaries and permissions
    ## $logDir/clamscan-audit.txt
    ## $logDir/integrity-fails.txt
    ## $logDir/chkrootkit-audit.txt
    ## $logDir/world-writable-files.txt
    ## $logDir/world-readable-files.txt
    ## $logDir/suid-binaries.txt
    ##
    ## Check for backdoors and general vulnerabilities
    ## $logDir/possible-pam-hooks.txt
    ## $logDir/lynis-audit.txt
    ## $logDir/wordpress-vulns.txt
    ## $logDir/open-ports.txt
    ##
    ## Verify your firewall rules with:
    ## sudo ufw list verbose
    ################################################################################
"