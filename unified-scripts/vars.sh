# Change working directory to the source of the script
[[ "$(dirname "${BASH_SOURCE[0]}")" != "." ]] && cd "$(dirname "${BASH_SOURCE[0]}")"
#
# Set environment variables
set -o pipefail
logDir="$(pwd)/logs/$(date +%Y.%m.%d-%H.%M.%S)"
pkgs="libpam-modules debsums bat unattended-upgrades sudo ufw rsyslog systemd needrestart lynis libpam-pwquality sed nano clamav chkrootkit rkhunter nikto auditd bash coreutils ca-certificates file"
crackerPkgs="doona xprobe arp-scan wireshark wireshark-qt tcpdump ettercap gvm bettercap macchanger openvas burpsuite sqlmap nikto ffuf dirb dirbuster feroxbuster netdiscover masscan johntheripper john hashcat hydra cewl crunch metasploit-framework armitage beef-xss beef-xss-framework searchsploit powersploit powershell-empire aircrack-ng kismet reaver"
insecPkgs="xinetd inetd telnetd-ssl inetutils-telnetd rlogind rsh-server rsh-client rexecd rbootd rstatd rusersd rwalld rexd finger netcat-openbsd tftpd tftpd-hpa snmp routed pppd identd sendmail inn ypbind ypserv"
insecureServices="telnet rlogind rshd rcmd rexecd rbootd rquotad rstatd rusersd rwalld rexd fingerd tftpd snmp netcat nc"
tempID=99999
flaggedRegex="(\bcurl\b|\bwget\b|\bbase64\b|\bchpasswd\b|\bnetcat\b|\bln\b|\bnc\b|(\b|/)bash\b|(\b|/)sh\b)"
sysctlConf="/etc/sysctl.d/99-security.conf"
realUsers=
allUsers=$(getent passwd | awk -F: '{ print $1 }')
services=(TERM=dumb systemctl list-unit-files --type=service --state=enabled --no-legend --plain | awk -F" " '{ print $1 }')
numRegex="^[0-9]+$"
placeholderConfigFiles=(/etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/after.rules /etc/ufw/after6.rules /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ssh/sshd_config /etc/rsyslog.conf /etc/systemd/journald.conf /etc/audit/auditd.conf /etc/audit/rules.d/audit.rules /etc/sudoers /etc/pam.d/common-password)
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
#
# Create the log directory
mkdir -p "$logDir"