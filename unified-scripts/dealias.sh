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
shopt -u expand_aliases 2>/dev/null || true
unalias -a 2>/dev/null || true
echo "
    ℹ️: Disabled alias expansion.
    ℹ️: Using wrapped functions to prevent possible malicious aliases.
"





#
# Helper Functions/Wrappers
#
# Special echo wrapper to remove trailing and leading whitespaces/newlines
function echo() {
    local msg="$*"
# Trim leading whitespace/newlines
    msg="${msg#"${msg%%[!$' \t\r\n']*}"}"
# Trim trailing whitespace/newlines
    msg="${msg%"${msg##*[!$' \t\r\n']}"}"
# If empty after trim print nothing
    [[ -z "$msg" ]] && return 0
    command printf "%s\n" "$msg"
}
#
# Echo 25 newlines opposed to clearing the terminal to allow for scrolling up
function clear() {
    printf "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"
}
#
# Prompt the user with a yes/no question
confirm() {
    local prompt="$1"
    if command -v whiptail >/dev/null 2>&1; then
        whiptail --title "Confirmation" --yesno "$prompt" 0 0
        return $?
    fi
# Fallback: terminal prompt
    read -r -p "$prompt [y/N]: " ans
    [[ "$ans" =~ ^[Yy]$ ]]
}
# Prompt the user to select things out of an abitrary checklist
checklist() {
    local title="$1"
    shift
    if command -v whiptail >/dev/null 2>&1; then
        local whiptailArgs=()
        local item
        for item in "$@"; do
            whiptailArgs+=("$item" "" "off")
        done
        whiptail --separate-output --checklist "$title" 0 0 0 "${whiptailArgs[@]}" 3>&1 1>&2 2>&3
        return $?
    fi
    echo "$title"
    local i=1
    local item
    for item in "$@"; do
        echo "  [$i] $item"
        ((i++))
    done
    read -r -p "Select items (comma-separated numbers), or blank for none: " sel
    [[ -z "$sel" ]] && return 0
# output selected items one per line (same as whiptail --separate-output)
    IFS=',' read -r -a nums <<< "$sel"
    for n in "${nums[@]}"; do
        n="${n//[[:space:]]/}"
        [[ "$n" =~ ^[0-9]+$ ]] || continue
        echo "${@:n:1}"
    done
}
#
# Pause the execution of the script
function pause() {
    if command -v whiptail >/dev/null 2>&1; then
        whiptail --title "SCRIPT PAUSED" --ok-button "Continue" --msgbox "Press [ENTER] or [RETURN] to continue..." 0 0
    else
        read -r -p "SCRIPT PAUSED - press Enter to continue..." _
    fi
}
# 
# Quick service decomissioning
function decommission() {
    local svc="$1"
    systemctl disable --now "$svc" || echo "⚠️: disable/stop failed for $svc"
    systemctl mask "$svc" || echo "⚠️: mask failed for $svc"
    echo "✅: $svc processed."
}
#
# Quickly apply SystemD override files for services
function sysdpatch() {
    local unit="$1"
    local service="${unit%.service}"
    local overrideFile="./systemd-overrides/$service.conf"
    local targetDir="/etc/systemd/system/$service.service.d"
    if ! confirm "Apply $service SystemD overrides"; then
        return 0
    fi
    if [[ ! -f "$overrideFile" ]]; then
        echo "⚠️: Override file not found: $overrideFile (skipping)"
        return 0
    fi
    mkdir -p "$targetDir"
    cp "$overrideFile" "$targetDir/override.conf"
    systemctl daemon-reload
# Restart the unit explicitly as a .service
    systemctl restart "$service.service" || echo "⚠️: Failed to restart $service.service"
    echo "✅: $service overrides applied & service restarted"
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
    elif [[ "$(cat /proc/1/comm 2>/dev/null)" != "systemd" ]]; then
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
prepUI() {
    export DEBIAN_FRONTEND=noninteractive
# Ensure fuser exists before lock checks
    if ! command -v fuser >/dev/null 2>&1; then
        apt-get -y update
        apt-get -y install psmisc
    fi
# dpkg/apt locks
    local i
    for i in {1..30}; do
        if fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || \
           fuser /var/lib/dpkg/lock >/dev/null 2>&1 || \
           fuser /var/lib/apt/lists/lock >/dev/null 2>&1; then
            sleep 2
        else
            break
        fi
    done
    apt-get -y update
# Ensure whiptail exists
    if ! command -v whiptail >/dev/null 2>&1; then
        apt-get -y install whiptail
    fi
}
prepUI || exit 1






#
# Environment Options
#
# Disable case-sensitivity for script user input
shopt -s nocasematch && echo "ℹ️: Responses are case insensitive."
#
# Makes echo automatically interpret backslash escapes like \n for newlines
shopt -s xpg_echo
# Force-reinstall/install "$@", preffering maintainer configurations over local configurations
secInstall() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get -y --no-install-recommends install -f --reinstall \
        -o Dpkg::Options::="--force-confnew" \
        -o Dpkg::Options::="--force-confdef" \
        "$@"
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