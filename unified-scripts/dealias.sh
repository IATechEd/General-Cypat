# Define some wrapper functions to avoid malicious $PATHs, but also to avoid excessive full path executions for better readability and file size
'unset' read command alias unalias shopt source export exit return local unset cd type if fi then elif function while do done
function ssh-keygen() { /usr/sbin/ssh-keygen "$@"; }
function dpkg-reconfigure() { /usr/sbin/dpkg-reconfigure "$@"; }
function clear() { /usr/bin/clear "$@"; }
function tee() { /usr/bin/tee "$@"; }
function sleep() { /usr/bin/sleep "$@"; }
function less() { /usr/bin/less "$@"; }
function xargs() { /usr/bin/xargs "$@"; }
function nano() { /usr/bin/nano "$@"; }
function flatpak() { /usr/bin/flatpak "$@"; }
function snap() { /usr/bin/snap "$@"; }
function sed() { /usr/bin/sed "$@"; }
function grep() { /usr/bin/grep "$@"; }
function find() { /usr/bin/find "$@"; }
function mv() { /usr/bin/mv "$@"; }
function logname() { /usr/bin/logname "$@"; }
function col() { /usr/bin/col "$@"; }
function rm() { /usr/bin/rm -I -- "$@"; }
function mkdir() { /usr/bin/mkdir -p "$@"; }
function getent() { /usr/bin/getent "$@"; }
function systemctl() { /usr/bin/systemctl "$@"; }
function clamscan() { /usr/bin/clamscan "$@"; }
function freshclam() { /usr/bin/freshclam "$@"; }
function chkrootkit() { /usr/bin/chkrootkit "$@"; }
function groups() { /usr/bin/groups "$@"; }
function cat() { /usr/bin/cat "$@"; }
function cp() { /usr/bin/cp "$@"; }
function usermod() { /usr/sbin/usermod "$@"; }
function userdel() { /usr/sbin/userdel "$@"; }
function groupadd() { /usr/sbin/groupadd "$@"; }
function passwd() { /usr/bin/passwd "$@"; }
function chage() { /usr/bin/chage "$@"; }
function lsattr() { /usr/bin/lsattr "$@"; }
function chattr() { /usr/bin/chattr "$@"; }
function mktemp() { /usr/bin/mktemp "$@"; }
function sysctl() { /usr/sbin/sysctl "$@"; }
function ufw() { /usr/sbin/ufw "$@"; }
function lynis() { /usr/sbin/lynis "$@"; }
function gem() { /usr/bin/gem "$@"; }
function wpscan() { /usr/local/bin/wpscan "$@"; }
#
# Special Echo wrapper to automatically interpret backslash escapes and echo with no leading intendations
echo() { command printf "%b\n" "$*" | sed "s/^[[:space:]]*//"; }
#
# APT wrappers to find the correct binary path
function apt-get() {
    if command -v /usr/bin/apt-get &>/dev/null; then /usr/bin/apt-get "$@";
    elif command -v /usr/sbin/apt-get &>/dev/null; then /usr/sbin/apt-get "$@";
    else
        echo "❌: CRITICAL - apt-get not found, is this a debian-based distro?"
        exit
    fi
}
function apt() {
    if command -v /usr/bin/apt &>/dev/null; then /usr/bin/apt "$@";
    elif command -v /usr/sbin/apt &>/dev/null; then /usr/sbin/apt "$@";
    else
        echo "❌: CRITICAL - apt not found, is this a debian-based distro?"
        exit
    fi
}
function dpkg() {
    if command -v /usr/bin/dpkg &>/dev/null; then /usr/bin/dpkg "$@";
    elif command -v /usr/sbin/dpkg &>/dev/null; then /usr/sbin/dpkg "$@";
    else
        echo "❌: CRITICAL - dpkg not found, is this a debian-based distro?"
        exit
    fi
}
function crontab() {
    if command -v /usr/bin/crontab &>/dev/null; then /usr/bin/crontab "$@";
    elif command -v /usr/sbin/crontab &>/dev/null; then /usr/sbin/crontab "$@";
    else
        echo "❌: crontab not found."
    fi
}
#
# Questionaire Prompt Function
echo "ℹ️: Answer questions with \"y\" or \"n\"."
function confirm() {
    while true; do
        echo "🟦 $1? [Y/N]: "
        read -rp "" answer

        case "$answer" in
            [Yy]*) return 0;;
            [Nn]*) return 1;;
            *) echo "Your options are \"y\" or \"n\"";;
        esac
    done
}
#
# Pause Script Function
function pause() { read -rp "Press [ENTER] to continue."; }
# 
# Service Decommissioning Function
function decommission {
    local serviceName="$1"
    local portNum="$2"
    local actionType="$3"

    echo "ℹ️: Disabling and masking ($serviceName)..."
    # Disable and stop the service immediately
    systemctl disable --now "$serviceName" 2>/dev/null
    # Mask the service to prevent manual or dependency-based restarts
    systemctl mask "$serviceName" 2>/dev/null

    if [[ -n "$portNum" ]]; then
        case "$actionType" in
            in)
                ufw deny in "$portNum"
                echo "✅: UFW denied IN $portNum for $serviceName."
                ;;
            out)
                ufw deny out "$portNum"
                echo "✅: UFW denied OUT $portNum for $serviceName."
                ;;
            both)
                ufw deny in "$portNum"
                ufw deny out "$portNum"
                echo "✅: UFW denied IN/OUT $portNum for $serviceName."
                ;;
            *)
                # No action needed
                ;;
        esac
    fi
    echo "✅: $serviceName disabled and masked."
}
#
# Helper function to apply SystemD overrides
function sysdpatch() {
    local serviceName="$1"
    local config_file="./drop-in/$serviceName.conf"
    local targetDir="/etc/systemd/system/$serviceName.service.d"
    
    if confirm "Apply $serviceName SystemD overrides (review $config_file)"; then
        nano "$config_file"
        mkdir -p "$targetDir"
        cp "$config_file" "$targetDir/override.conf"
        systemctl daemon-reload
        systemctl try-restart "$serviceName" 2>/dev/null || true
        echo "✅: $serviceName overrides applied (daemon-reload + try-restart)."
    fi
}
#
# Permission check function
permissionCheck() {
    if [[ "$EUID" -ne 0 ]]; then
        echo "
            ❌: Must run as root. Use the command below:
            sudo bash $0"
        exit 1
    fi
    if [ -z "$BASH_VERSION" ]; then
        echo "❌: Shell must be Bash."
        exit 4
    fi
    echo "✅: Environment verified (Root/Bash)."
}
#
# Shell type check function
shellCheck() {
    if [ -z "$BASH_VERSION" ]; then
        echo "❌: This script must be ran in Bash."
        exit 4
    else
        echo "✅: Shell Confirmed as Bash."
    fi
}
#
# Helper function to force reinstall something if it already is installed with new configurations or to newly install; both without installing recommended packages
secInstall() { apt-get --no-install-recommends install -f -y --reinstall -o Dpkg::Options::="--force-confnew" $@; }


# Disable alias expansion
shopt -u expand_aliases || unalias -a && echo "
    ℹ️: Disabled alias expansion.
    ℹ️: Using wrapped functions to prevent possible malicious aliases.
"
#
# Disable case-sensitivity for script user input
shopt -s nocasematch && echo "ℹ️: Disabled case-sensitivity for responses."
#
# Makes echo automatically interpret backslash escapes like \n for newlines
shopt -s xpg_echo