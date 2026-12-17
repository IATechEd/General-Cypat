#!/usr/bin/env bash





#
# Environment
#
declare -r file_export="/etc/profile.d/linsec-profile-$(date +%s).sh"
exec {out}>"${file_export}"





#
# Shell Opts (via set)
#
declare -A unselected=()
while IFS='' read -r -d $'\n' index; do
	unselected+=(["${index}"]='')
done < <(set -o | cut -d $'\t' -f 1)
selected=()
while IFS='' read -r -d '' index; do
	selected+=("${index}")
	unset "unselected[${index}]"
done < <(PS2='Select sets to enable (unselected ones are presumed disabled)' cl-new -m -o "${!unselected[@]}")
printf 'set -%s' "${selected[@]}" >"${out}"
printf 'set +%s' "${unselected[@]}" >"${out}"





#
# Shell Opts (via shopt)
#
declare -A unselected=()
while IFS=$' \t' read -r shopt _; do
	unselected+=(["${shopt}"]='')
done < <(shopt)
selected=()
while IFS='' read -r -d '' index; do
	selected+=("${index}")
	unset "unselected[${index}]"
done < <(PS2='Select shell options to enable, ones not selected will be disabled.' cl-new -m -o "${!unselected[@]}")
echo "shopt -s ${selected[*]}" >"${out}"
echo "shopt -u ${unselected[*]}" >"${out}"





#
# Builtins
#
declare -A unselected=()
while IFS=$' ' read -r _ builtin; do
	unselected+=(["${builtin}"]='')
done < <(enable)
while IFS='' read -r -d '' index; do
	disables+=("${index}")
	unset 'unselected["${index}"]'
done < <(PS2='Select shell options to disable.' cl-new -m -o "${!unselected[@]}")
echo "enable -n ${disables[*]}" >"${out}"





#
# Umask
#
until (
	if [[ ! ${umask} =~ ^[0-9]{1,4}$ ]]; then
		log i 'UMASK must be between 1-4 digits.'
		exit 1
	fi
	if ! bash -t -c "umask ${umask}" &>/dev/null; then
		log i 'Each digit of the UMASK must be a sum of some combination of 1, 2 and 4.'
		exit 2
	fi
); do
	IFS='' read -r -p 'Please enter a UMASK: ' -d $'\n' umask
done
echo "umask ${umask}" >"${out}"





#
# Miscelaneous
#
declare -A unselected=(
	['Disable LD_PRELOAD']="declare -r LD_PRELOAD=''"
	['Harden LOGNAME']='declare -r LOGNAME'
	['Harden Bash history']="declare -r HISTFILE HISTSIZE='-1' HISTFILESIZE='-1' HISTIGNORE='' HISTCONTROL='ignoreboth'"
)
while IFS='' read -r -d '' index; do
	echo "${unselected["${index}"]}" >"${out}"
done < <(PS2='Select miscelaneous configurations to apply' cl-new -m -o "${!unselected[@]}")





#
# Apply
#
mapfile -t -d '' existing < <(find /etc/profile.d -type f -name 'linsec-profile-*.sh' -print0)
if ((${#existing[@]})); then
	log w 'Confirmed presence of existing Linsec shell profile(s).'
	selection="$(PS2='Delete, disable or keep?' cl-new Keep Disable Delete)"
	case "${selection}" in
	'Disable')
		for path in "${existing[@]}"; do
			mv -v -- "${path}"{,'.bak'}
		done
		;;
	'Delete')
		rm -v -- "${existing[@]}"
		;;
	esac
fi
printf '%s\n' "${profile[@]}" >"${out}"
