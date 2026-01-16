#!/bin/bash
#
# Variables & Functions exclusive to main.sh
#
# Define the settings to update
loginDefConfigs=(
	"PASS_MAX_DAYS 90"
	"PASS_MIN_DAYS 7"
	"PASS_WARN_AGE 14"
	"ENCRYPT_METHOD YESCRYPT"
	"UMASK 027"
	"CREATE_HOME yes"
	"USERGROUPS_ENAB yes"
)
#
# Packages to install
pkgs=(
	psmisc
	whiptail
	debconf
	libpam-modules
	bat
	unattended-upgrades
	sudo
	ufw
	rsyslog
	systemd
	needrestart
	libpam-pwquality
	sed
	nano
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
	nikto
	gvm
	bettercap
	macchanger
	openvas
	burpsuite
	sqlmap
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
	cmospwd
	cupp3
	fcrackzip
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
insecServices=(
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
	/etc/cron.allow
	/etc/at.allow
)
#
#
shellRCs=(
	/etc/bash.bashrc
	~/.bashrc
	/etc/zsh/zshrc
	~/.zshrc
)
#
# The ID to count down from for each demoted/changed UID/GID
tempID=99999
#
# The file to post kernel-hardening parameters to
sysctlConf="/etc/sysctl.d/99-security.conf"
#
# All the users on the system
allUsers=$(getent passwd | awk -F: '{ print $1 }')
#
# All services on the system
services=("$(TERM=dumb systemctl list-unit-files --type=service --no-legend --plain | awk '{ print $1 }')")
#
# Remove existing values for a configuration and add your own
function safeAdd() {
	key=$(echo "$1" | cut -d" " -f1)
	value=$(echo "$1" | cut -d" " -f2)
	file="$2"
	
	sed -i "/^$key\s/d" "$file"
	echo -e "$key\t$value" >>"$file"
}
# 
# Quick service decomissioning
function decommission {
	# Disable, stop and mask the service immediately
	systemctl disable --now "$1" &&\
		systemctl mask "$1" &&\
		echo "✅: $1 disabled and masked."
}