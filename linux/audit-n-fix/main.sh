#!/usr/bin/env bash





#
# Environment Setup
#
# CD into the script's parent directory;
# Source global functions and variables.
cd "$(dirname "${0}")" || exit 69
#
# Source library commands
[[ -d "../lib/" ]] || exit 69
for function in "../lib/"*; do
	. "${function}"
done
#
# Secure UMASK
umask 077
#
# Include hidden directories when globbing
# Trying to avoid errors when globbing results in nothing, & set case insensitivity for responses.
# Unset aliases & disable alias expansion
# Make a pipeline's exit code the exit code of the last failed command of the pipelines
shopt -s dotglob nullglob nocasematch
unalias -a
set -o pipefail





#
# Helper Variables
#
# Load the PATH variable into an array, then all executables in the PATH into an array
mapfile -td ':' paths < <(printf '%s' "${PATH}")
mapfile -td '' binaries < <(find "${paths[@]}" -maxdepth 1 -type f -executable -print0)
#
# Load all interactive, non-interactvie, and all users into their respective arrays
mapfile -t int_users < <(
	grep -vE '/(nologin|false|true)$' /etc/passwd |
		awk -F: '$3 >= 1000 { print $1 }'
)
mapfile -t nonint_users < <(
	grep -E '/(nologin|false|true)$' /etc/passwd |
		awk -F: '$3 < 1000 { print $1 }'
)
mapfile -t all_users < <(cut -d: -f1 < /etc/passwd)
#
# Store OS details in an associative array.
declare -A os_info
while IFS='=' read -r key value; do
	value="${value%\"}"
	value="${value#\"}"
	os_info["${key}"]="${value}"
done < /etc/os-release





#
# Environment Check
#
log i 'Running environment checks...'
#
# 1. Is this running in Bash & NOT sourced?
if [[ -z ${BASH_SOURCE[0]} ]]; then
	errors+=('Script must be ran by Bash intepreter & must NOT be sourced.')
#
# 2. Does this script have root permissions?
elif [[ ${EUID} -ne 0 ]]; then
	errors+=("Must run as root. Try (sudo bash ${0}).")
#
# 3. Is the active init. system SystemD?
elif [[ "$(< /proc/1/comm)" != systemd ]]; then
	errors+=('System is not using SystemD which is the only system daemon supported by this script.')
#
# 4. Is the output a terminal?
elif [[ ! -t 0 ]]; then
	errors+=('All scripts here require an interactive terminal.')
fi
#
# If the exit variable is set, exit.
if [[ ${#errors[@]} -ge 1 ]]; then
	for error in "${errors[@]}"; do log e "${error}"; done
	log w 'One or more startup checks failed.'
	confirm 'Continue' || exit 69
else
	log i 'Passed startup checks.'
fi





#
# Discovery & Execution
#
# Locate all scripts and fetch their descriptions.
declare -A options
while read -r script; do
	options["$(basename "${script}"): $(grep '^### ' "${script}" | sed 's/### //')"]="${script}"
done < <(find scripts -name '*.sh')
#
# List them off--select 1.
script="${options["$(checklist -t 'Choose a script to run' "${!options[@]}")"]}"
if [[ -x ${script} ]]; then
	# Find a valid file name for the log file
	# Log to master a log file
	session_id=1
	while compgen -G "*-${session_id}.log" > /dev/null; do ((session_id++)); done
	main_log="logs/$(basename "${script}" | sed 's/\.sh//g')-${session_id}.log"
	mkdir -p "$(dirname -- "${main_log}")" && : >> "${main_log}"
	exec &> >(tee -a "${main_log}")
	#
	# Execute the script
	. "${script}"
else
	log e <<- EOF
		A fatal error occured:
		    Attempted executable path - ${script}
		    Path $([[ -f ${script} ]] || printf 'does not') exist or is a directory.
		    Path is $([[ -x ${script} ]] || printf 'not') executable.
	EOF
fi





#
# Exit
#
# Fetch log files, clear the screen, & print the summary.
mapfile -t log_files < <(timeout 5 find ./logs -maxdepth 1 -type f -name "*${session_id}.log")
clear
cat <<- EOF
	  ---{=========}###[@]###{===========}---
	        WINDOWS AT LOSS AT THE
	           AGAPE FREEDOM OF LINUX
	  ---{=========}###[@]###{===========}---

	      Cybersecurity is great; though,
	    people often have their priorities
	       mixed up. Make sure you have
	        good password hygiene and
	         a good password manager.

	-----<============>{x}<============>-----
EOF
if [[ ${#log_files[@]} -ge 1 ]]; then
	printf 'Here are the log files from this session:\n'
	printf '%s\n' "${log_files[@]}"
else
	log w "That's strange, no log files were detected."
fi
exit 0
