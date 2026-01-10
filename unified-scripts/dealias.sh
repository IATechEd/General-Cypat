#!/bin/bash
# 
# Operation Integrity
#
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
"unset" whiptail debconf dpkg groupmod printf ps clear tee xargs touch snap flatpak grep chmod chown stat sed read mv find rm mkdir getent logname systemctl sysctl ufw chkrootkit gem lynis wpscan groups groupadd usermod userdel dpkg-reconfigure chage lsattr chattr passwd cat cp clamscan command alias unalias shopt source export exit return local unset cd type if "fi" continue "then" elif function while "do" "done" ssh-keygen pam-auth-update install





#
# Helper Functions/Wrappers
#
# Special echo wrapper to remove trailing and leading whitespaces/newlines
function echo() {
    command echo "$("echo" "$1" | xargs -oI string echo "string")"
}
#
# Echo 25 newlines opposed to clearing the terminal to allow for scrolling up
function clear() {
    printf "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"
}
#
# Prompt the user with a yes/no question
function confirm() {
    xargs -oI str whiptail --title "Confirmation" --yesno "str?" 0 0
}
# Prompt the user to select things out of an abitrary checklist
function checklist() {
    # Parse the args into a whiptail checklist format
    local title="$1"
    local items="$2"
    whiptailArgs=()
    for item in "${items[@]}"; do
        whiptailArgs+=("$item" "" "off")
    done
    #
    # Return the results of the checklist prompt
    whiptail --separate-output --checklist "$title" 0 0 0 "${whiptailArgs[@]}" 3>&1 1>&2 2>&3
}
#
# Pause the execution of the script
function pause() {
    whiptail --title "SCRIPT PAUSED" --ok-button "Continue" --msgbox "Press [ENTER] or [RETURN] to continue..." 0 0
}
# 
# Quick service decomissioning
function decommission {
    # Disable, stop and mask the service immediately
    systemctl disable --now "$1" &&\
    systemctl mask "$1" &&\
    echo "✅: $1 disabled and masked."
}
#
# Quickly apply SystemD override files for services
function sysdpatch() {
    local service="${1%.service}"
    local overrideFile="./systemd-overrides/$service.conf"
    local targetDir="/etc/systemd/system/$service.service.d"
    
    if confirm "Apply $service SystemD overrides"; then
        mkdir -p "$targetDir"
        cp "$overrideFile" "$targetDir/override.conf"
        systemctl daemon-reload
        systemctl restart "$service"
        echo "✅: $service overrides applied & service restarted"
    fi
}
#
# Check for root permissions, if the script is running in a Bash shell and if the system daemon is SystemD
function envCheck() {
    if [ -z "$BASH_VERSION" ]; then
        echo "❌: Shell must be Bash."
        exit 1
    elif [ "$EUID" -ne 0 ]; then
        echo "
            ❌: Must run as root. Use the command below:
            sudo bash $0
        "
        exit 2
    elif ! [ "$(ps -p 1 -o comm=)" == "systemd" ]; then
        echo "❌: System is not using SystemD which is the only system daemon supported by this script."
        exit 3
    fi
    echo "
        ✅: Running script with root permissions
        ✅: Running script with Bash
        ✅: Running system with SystemD as the system daemon
    "
}
envCheck
#
# Force-reinstall/install "$@", preffering maintainer configurations over local configurations
function secInstall() {
    apt-get update
    apt-get --no-install-recommends install -f -y --reinstall -o Dpkg::Options::="--force-confnew" "$@";
}





#
# Environment Options
#
# Disable alias expansion
shopt -u expand_aliases || unalias -a &&\
echo "
    ℹ️: Disabled alias expansion.
    ℹ️: Using wrapped functions to prevent possible malicious aliases.
"
#
# Disable case-sensitivity for script user input
shopt -s nocasematch && echo "ℹ️: Responses are case insensitive."
#
# Makes echo automatically interpret backslash escapes like \n for newlines
shopt -s xpg_echo