#!/bin/bash
# 
# Operation Integrity
#
# Minimal $PATHs
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#
# Remove possible masking functions/aliases
"unset" fuser whiptail debconf dpkg groupmod local shift ps clear tee xargs touch snap flatpak grep chmod chown stat sed read mv find rm mkdir getent logname systemctl sysctl ufw chkrootkit gem lynis wpscan groups groupadd usermod userdel dpkg-reconfigure chage lsattr chattr passwd cat cp clamscan command alias unalias shopt source export exit return local unset cd type if "fi" continue "then" elif function while "do" "done" ssh-keygen pam-auth-update install




#
# Helper Functions/Wrappers
#
# Special echo wrapper to remove trailing and leading whitespaces/newlines
function echo() {
	command echo -e "$@" | xargs
}
#
# Echo 25 newlines opposed to clearing the terminal to allow for scrolling
function clear() {
	command echo -e "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"
}
#
# Prompt the user with a yes/no question
confirm() {
	local prompt="$1"
	#
	# Prompt with whiptail
	if command -v whiptail >/dev/null; then
		whiptail --title "Confirmation" --yesno "$prompt" 0 0
		return $?
	fi
	#
	# Prompt with read command as a fallback
	read -rp "$prompt? [Y/N]: " answer
	[[ "$answer" =~ ^[Yy]$ ]]
}
#
# Prompt with a checklist/radiolist
checklist() {
	local title="$1"
	local type="$2"
	shift 2
	local items=("$@")
	#
	# Prompt with Whiplash
	if command -v whiptail >/dev/null; then
		# Parse the input into options for the user
		local menuOptions=()
		for item in "${items[@]}"; do
			menuOptions+=("$item" "" "off")
		done
		#
		# Swapping outputs: 3 becomes 1 (stdout), 1 becomes 2 (stderr), 2 becomes 3 (old stderr)
		whiptail --separate-output --"$2" "$title" 0 0 0 "${menuOptions[@]}" 3>&1 1>&2 2>&3
		return "$?"
	fi
	#
	# Prompt with read command if whiplash isn't possible
	clear
	#
	# Give the user their options
	echo "$title"
	local i=1
	for item in "${items[@]}"; do
		echo ">	$i) $item"
		((i++))
	done
	#
	# Prompt the user for their answer
	echo
	read -rp "Type numbers (comma-separated) or [ENTER] for none: " selection
	[[ -z "$selection" ]] &&\
	return 0
	#
	# Parse response - Replace commas with spaces and load into an array
	local selection="${selection//,/ }"
	local selection=("$selection")
	#
	for choice in "${selection[@]}"; do
		# Ensure the input is an expected value and return the choices
		[[ "$choice" =~ ^[0-9]+$ ]] &&\
		(( choice > 0 && choice <= ${#items[@]} )) &&\
		echo "${items[$((choice-1))]}"
	done
}
#
# Pause the execution of the script
function pause() {
	# If whiplash is installed, use it for the pause prompt
	command -v whiptail >/dev/null 2>&1 &&\
	whiptail --title "SCRIPT PAUSED" --ok-button "Continue" --msgbox "Press [ENTER] or [RETURN] to continue..." 0 0 ||\
	#
	# ...else, use the standard read command to pause.
	echo "
		⏸️ ⏸️ ⏸️ ===> SCRIPT IS PAUSED <=== ⏸️ ⏸️ ⏸️
		Press [ENTER] / [RETURN] to unpause the script.
		⏸️ ⏸️ ⏸️ ===> SCRIPT IS PAUSED <=== ⏸️ ⏸️ ⏸️
	"
	read -r && echo "✅: Script unpaused."
}
# 
# Quick service decomissioning
function decommission() {
	systemctl disable --now "$1" && systemctl mask "$1" &&\
	echo "✅: Disabled and masked ($1)." ||\
	echo "❌: Couldn't disable/mask ($1)."
}
#
# Quickly apply SystemD override files for services
function sysdpatch() {
	local unit="$1"
	local service="${unit%.service}"
	local overrideFile="./systemd-overrides/$service.conf"
	local targetDir="/etc/systemd/system/$service.service.d"
	mkdir -p "$targetDir"
	#
	# Confirm the user wants to apply the patch
	confirm "Apply ($service) SystemD overrides" || return 0
	#
	# Apply the patch
	if ! cp "$overrideFile" "$targetDir/override.conf"; then
		echo "❌: Couldn't apply patch for ($service)."
		return 0
	fi
	#
	# Restart the service with new patches
	systemctl daemon-reload
	systemctl restart "$service.service" || echo "⚠️: Failed to restart ($service)"
	echo "✅: ($service) patched and restarted."
}
#
# Check for root permissions, if the script is running in a Bash shell and if the system daemon is SystemD
function envCheck() {
	if [ -z "${BASH_SOURCE[0]}" ]; then
		echo "❌: Shell must be Bash and script be NOT sourced"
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
# Install Whiptail 
function prepUI() {
	# Ensure fuser exists before lock checks
	command -v fuser >/dev/null 2>&1 || secInstall psmisc
	#
	# Await for concurrent APT instances to close (up to 60s)
	for i in {1..12}; do
		# Check for lock files
		fuser \
			/var/lib/dpkg/lock-frontend \
			/var/lib/dpkg/lock \
			/var/lib/apt/lists/lock \
			>/dev/null 2>&1 >/dev/null ||\
		break
		#
		# Pause for 5 seconds before checking again
		echo "ℹ️: DPKG/APT is still in use—waiting for it to finish"
		sleep 5
	done
	#
	# Install whiptail non-interactively if it's not installed
	export DEBIAN_FRONTEND=noninteractive
	command -v whiptail >/dev/null 2>&1 ||\
	secInstall whiptail
}
prepUI






#
# Environment Options
#
# Disable case-sensitivity for script user input
shopt -s nocasematch && echo "ℹ️: Responses are case insensitive."
#
# Makes echo automatically interpret backslash escapes like \n for newlines
shopt -s xpg_echo
#
# Force-reinstall/install "$@", preffering maintainer configurations over local configurations
secInstall() {
	export DEBIAN_FRONTEND=noninteractive
	apt-get -y --no-install-recommends install -f --reinstall \
		-o Dpkg::Options::="--force-confnew" \
		-o Dpkg::Options::="--force-confdef" \
		"$@"
}
#
# Disable alias expansion
shopt -u expand_aliases 2>/dev/null || true
unalias -a 2>/dev/null || true
echo "
	ℹ️: Disabled alias expansion.
	ℹ️: Using wrapped functions to prevent possible malicious aliases.
"






#
# Environment Setup
#
# Change working directory to the source of the script
#cd "$0" || { 
#	echo "
#		❌: Couldn't CD into the script's root directry
#		❌: The script needs to run in the directory it's stored at but can't CD into it, so exiting the script.
#	"
#	exit 4
#}
#
# Make a pipeline's exit code the exit code of the last failed command of the pipelines
set -o pipefail
#
# Directory to store logs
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