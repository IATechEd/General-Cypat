#!/bin/bash
# 
# Operation Integrity
#
# Minimal $PATHs
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#
# Remove possible masking functions/aliases
"unset" whiptail debconf dpkg groupmod printf ps clear tee xargs touch snap flatpak grep chmod chown stat sed read mv find rm mkdir getent logname systemctl sysctl ufw chkrootkit gem lynis wpscan groups groupadd usermod userdel dpkg-reconfigure chage lsattr chattr passwd cat cp clamscan command alias unalias shopt source export exit return local unset cd type if "fi" continue "then" elif function while "do" "done" ssh-keygen pam-auth-update install
#
# Disable alias expansion
shopt -u expand_aliases || unalias -a &&\
echo "
    ℹ️: Disabled alias expansion.
    ℹ️: Using wrapped functions to prevent possible malicious aliases.
"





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
    command echo "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"
}
#
# Prompt the user with a yes/no question
function confirm() {
    xargs -oI str whiptail --title "Confirmation" --yesno "str?" 0 0
}
# Prompt the user to select things out of an abitrary checklist
function checklist() {
    local title="$1"
    local type="$2"
    shift 2
    
    local whiptailArgs=()
    for item in "$@"; do
        whiptailArgs+=("$item" "" "OFF")
    done

    whiptail --separate-output --title "$title" --"$type" \
    "Use [SPACE] to select, [ENTER] / [RETURN] to confirm:" 0 0 0 \
    "${whiptailArgs[@]}" 3>&1 1>&2 2>&3
}
#
# Pause the execution of the script
function pause() {
    whiptail --title "SCRIPT PAUSED" --ok-button "Continue" --msgbox "Press [ENTER] / [RETURN] to continue..." 0 0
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
# Environment Setup
#
# Change working directory to the source of the script
[ "$(dirname "${BASH_SOURCE[0]}")" != "." ] && cd "$(dirname "${BASH_SOURCE[0]}")" || exit 5
#
# Make a pipeline's exit code the exit code of the last failed command of the pipelines
set -o pipefail
#
# Directory to send logs to
logDir="$(pwd)/logs/$(date +%Y.%m.%d-%H.%M.%S)"
mkdir -p "$logDir"
#
# A summary provided to the user at the end of the runtime of the script informing them of where to look for more info
exitSummary="
    🟩🟩🟩🟩🟩 Script Succeeded 🟩🟩🟩🟩🟩
    
    Please review all generated audit reports for any remaining issues
    Check for suspicious files:
    >   $logDir/immutable-files.txt
    >   $logDir/append-only-files.txt
    >   $logDir/media-files.txt
    >   $logDir/suspect-scripts.txt
    
    Check for bad binaries and permissions
    >   $logDir/clamscan-audit.txt
    >   $logDir/integrity-fails.txt
    >   $logDir/chkrootkit-audit.txt
    >   $logDir/world-writable-files.txt
    >   $logDir/world-readable-files.txt
    >   $logDir/suid-binaries.txt
    
    Check for backdoors and general vulnerabilities
    >   $logDir/possible-pam-hooks.txt
    >   $logDir/lynis-audit.txt
    >   $logDir/wordpress-vulns.txt
    >   $logDir/open-ports.txt
    
    Verify your firewall rules with:
    >   sudo ufw list verbose

    🟩🟩🟩🟩🟩 Script Succeeded 🟩🟩🟩🟩🟩
"