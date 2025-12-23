# Change working directory to the source of the script
[[ "$(dirname "${BASH_SOURCE[0]}")" != "." ]] && cd "$(dirname "${BASH_SOURCE[0]}")"
#
# Set environment variables
export logDir="$(pwd)/logs/$(date +%Y.%m.%d-%H.%M.%S)"
export pkgs="unattended-upgrades sudo ufw rsyslog systemd needrestart lynis libpam-pwquality sed nano clamav chkrootkit rkhunter nikto auditd bash coreutils ca-certificates file"
export crackerPkgs="arp-scan wireshark wireshark-qt tcpdump ettercap gvm bettercap macchanger openvas burpsuite sqlmap nikto ffuf dirb dirbuster feroxbuster netdiscover masscan johntheripper john hashcat hydra cewl crunch metasploit-framework armitage beef-xss beef-xss-framework searchsploit powersploit powershell-empire aircrack-ng kismet reaver"
export insecPkgs="telnetd-ssl inetutils-telnetd rlogind rsh-server rsh-client rexecd rbootd rstatd rusersd rwalld rexd finger netcat-openbsd tftpd tftpd-hpa snmp routed pppd identd sendmail inn ypbind ypserv"
export insecureServices="telnet rlogind rshd rcmd rexecd rbootd rquotad rstatd rusersd rwalld rexd fingerd tftpd snmp netcat nc"
export tempUID=50000
export redFlagRegex="(\bcurl\b|\bwget\b|\bbase64\b|\bchpasswd\b|\bnetcat\b|\bln\b|\bnc\b|(\b|/)bash\b|(\b|/)sh\b)"
export sysctlConf="/etc/sysctl.d/99-security.conf"
export exitSummary="
################################################################################
## 🏁 Script Finished Gracefully!
##
## A screenlog of your terminal session during the script's runtime was placed at the location below:
## $logDir/screenlog_readable.txt
##
## Please review all generated audit reports for any remaining issues:
## $logDir/immutable-files.txt
## $logDir/append-only-files.txt
## $logDir/possible-pam-hooks.txt
## $logDir/media-files.txt
## $logDir/ASCII-files.txt
## $logDir/suspect-scripts.txt
## $logDir/lynis-audit.txt
## $logDir/clamscan-audit.txt
## $logDir/chkrootkit-audit.txt
## $logDir/firewall-ruleset.txt
## $logDir/world-writable-files.txt
## $logDir/world-readable-files.txt
## $logdir/wordpress-vulns.txt
################################################################################
"
#
# Create the log directory
mkdir "$logDir"