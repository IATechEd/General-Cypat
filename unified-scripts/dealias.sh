# Define minimalized $PATH variable
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#
# Run unset over every command that'll be used and shell keywords
'unset' clear tee xargs touch snap flatpak grep chmod chown stat sed read mv find rm mkdir getent logname systemctl sysctl ufw chkrootkit gem lynis wpscan groups groupadd usermod userdel dpkg-reconfigure chage lsattr chattr passwd cat cp clamscan command alias unalias shopt source export exit return local unset cd type if fi continue then elif function while do done ssh-keygen pam-auth-update
#
function echo() { command printf "%b\n" "$*" | sed "s/^[[:space:]]*//"; } # Special Echo wrapper to automatically interpret backslash escapes and echo with no leading intendations
function clear() { echo -e "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"; } # Echo a bunch of newlines instead of clearly the terminal to allow for scrolling if the user so desires
#
# Helper functions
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
function pause() { read -rp "Press [ENTER] to continue."; }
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
    local confFile="./systemd-overrides/$serviceName.conf"
    local targetDir="/etc/systemd/system/$serviceName.service.d"
    
    if confirm "Apply $serviceName SystemD overrides"; then
        mkdir -p "$targetDir"
        cp "$confFile" "$targetDir/override.conf"
        systemctl daemon-reload
        systemctl restart "$serviceName"
        echo "✅: $serviceName overrides applied & service restarted"
    fi
}
#
# Check for sufficient permissions
function permissionCheck() {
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
# Check for correct shell type
function shellCheck() {
    if [ -z "$BASH_VERSION" ]; then
        echo "❌: This script must be ran in Bash."
        exit 4
    else
        echo "✅: Shell Confirmed as Bash."
    fi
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