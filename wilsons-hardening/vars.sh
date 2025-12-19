# Change working directory to the source of the script
[[ "$(dirname "${BASH_SOURCE[0]}")" != "." ]] && cd "$(dirname "${BASH_SOURCE[0]}")"
#
# Set environment variables
export logDir="$(pwd)/logs/$(date +%Y.%m.%d-%H.%M.%S)"
export pkgs="dos2unix sudo ssh ufw rsyslog systemd needrestart lynis libpam-pwquality sed nano clamav chkrootkit rkhunter auditd bash coreutils ca-certificates file"
export crackerPkgs="arp-scan wireshark wireshark-qt tcpdump ettercap gvm bettercap macchanger openvas burpsuite sqlmap nikto ffuf dirb dirbuster feroxbuster netdiscover masscan johntheripper john hashcat hydra cewl crunch metasploit-framework armitage beef-xss beef-xss-framework searchsploit powersploit powershell-empire aircrack-ng kismet reaver"
export insecPkgs="telnetd-ssl inetutils-telnetd rlogind rsh-server rsh-client rexecd rbootd rstatd rusersd rwalld rexd finger netcat-openbsd tftpd tftpd-hpa snmp routed pppd identd sendmail inn ypbind ypserv"
export insecSvcs="telnet rlogind rshd rcmd rexecd rbootd rquotad rstatd rusersd rwalld rexd fingerd tftpd snmp netcat nc"
export tempUID=50000
export redFlagRegex="(\bcurl\b|\bwget\b|\bbase64\b|\bchpasswd\b|\bnetcat\b|\bln\b|\bnc\b|(\b|/)bash\b|(\b|/)sh\b)"
#
# Create the log directory
mkdir "$logDir"