# Define minimalized $PATH variable and unset any aliases/functions masking commands
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
"unset" dpkg groupmod printf ps clear tee xargs touch snap flatpak grep chmod chown stat sed read mv find rm mkdir getent logname systemctl sysctl ufw chkrootkit gem lynis wpscan groups groupadd usermod userdel dpkg-reconfigure chage lsattr chattr passwd cat cp clamscan command alias unalias shopt source export exit return local unset cd type if fi continue then elif function while do done ssh-keygen pam-auth-update install
#
# Helper functions
# Special echo wrapper to remove trailing and leading whitespaces/newlines
function echo() {
    printf "%b" "$*" |\
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' |\
    sed -e '/./,$!d' |\
    sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'

    printf "\n"
}
#
# Echo a bunch of newlines instead of clearly the terminal to allow for scrolling if the user so desires
function clear() {
    command echo -e "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"
}
#
# Prompt the user with a yes/no question
echo "ℹ️: Answer questions with \"y\" or \"n\"."
function confirm() {
    while true; do
        echo "🟦 $1? [Y/N]: "
        read -rp "" answer

        case "$answer" in
            [Yy]) return 0;;
            [Nn]) return 1;;
            *) echo "Your options are \"y\" or \"n\"";;
        esac
    done
}
#
# Pause the execution of the script
function pause() {
    read -rp "Press [ENTER] to continue."
}
# 
# Quick service decomissioning
function decommission {
    local serviceName="$1"
    echo "ℹ️: Disabling and masking ($serviceName)..."
    #
    # Disable and stop the service immediately
    systemctl disable --now "$serviceName"
    #
    # Mask the service to prevent manual or dependency-based restarts
    systemctl mask "$serviceName"
    echo "✅: $serviceName disabled and masked."
}
#
# Quickly apply SystemD override files for services
function sysdpatch() {
    local serviceName="$1"
    local configFile="./systemd-overrides/$serviceName.conf"
    local targetDir="/etc/systemd/system/$serviceName.service.d"
    
    if confirm "Apply $serviceName SystemD overrides"; then
        mkdir -p "$targetDir"
        cp "$configFile" "$targetDir/override.conf"
        systemctl daemon-reload
        systemctl restart "$serviceName"
        echo "✅: $serviceName overrides applied & service restarted"
    fi
}
#
# Check for root permissions, if the script is running in a Bash shell, and if the system daemon is SystemD
function envCheck() {
    if [[ "$EUID" -ne 0 ]]; then
        echo "
            ❌: Must run as root. Use the command below:
            sudo bash $0"
        exit 1
    fi
    if [[ -z "$BASH_VERSION" ]]; then
        echo "❌: Shell must be Bash."
        exit 2
    fi
    if ! [[ $(ps -p 1 -o comm=) == "systemd" ]]; then
        echo "❌: Woah there, this script is only compatible with SystemD!"
        exit 3
    fi
    echo "
        ✅: Running script with root permissions
        ✅: Running script with Bash
        ✅: Running system with SystemD as the system daemon
    "
}
#
# Helper function to force reinstall something if it already is installed with new configurations or to newly install; both without installing recommended packages
function secInstall() {
    apt-get update
    apt-get --no-install-recommends install -f -y --reinstall -o Dpkg::Options::="--force-confnew" $@;
}


# Disable alias expansion
shopt -u expand_aliases || unalias -a &&\
echo "
    ℹ️: Disabled alias expansion.
    ℹ️: Using wrapped functions to prevent possible malicious aliases.
"
#
# Disable case-sensitivity for script user input
shopt -s nocasematch && echo "ℹ️: Disabled case-sensitivity for responses."
#
# Makes echo automatically interpret backslash escapes like \n for newlines
shopt -s xpg_echo