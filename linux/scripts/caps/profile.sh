#!/usr/bin/env bash





#
# Shell Opts (via set)
#
declare -A slug=()
slug=(
	['Mark variables which are modified or created for export']='a'
	['Notify of job termination immediately']='b'
	['Exit immediately if a command exits with a non-zero status']='e'
	['Remember the location of commands as they are looked up']='h'
	['All assignment arguments are placed in the environment for a command']='k'
	['Read commands but do not execute them']='n'
	['Exit after reading and executing one command']='t'
	['Treat unset variables as an error when substituting']='u'
	['Print shell input lines as they are read']='v'
	['Print commands and their arguments as they are executed']='x'
	['Enable brace expansion']='B'
	['Enable ! style history substitution.']='H'
	['Enable inheritence of ERR trap by shell functions']='E'
	['Enable inheritence of DEBUG and RETURN traps by shell functions']='T'
	['Enable job control']='m'
	['Disable resolving of symbolic links when executing commands like cd']='P'
	['Disable overwrite of existing regular files by redirection of output']='C'
	['Disable globbing']='f'
	['Disable processing of the $ENV file and importing of shell functions']='p'
)
while IFS='' read -r -d '' index; do
	sets+=("${slug["${index}"]}")
	unset "slug[${index}]"
done < <(PS2='Select shell options to enable, ones not selected will be disabled.' cl-new -m -o "${!slug[@]}")
profile+=("set -${sets[*]}")
profile+=("set +${slug[*]}")





#
# Shell Opts (via shopt)
#
declare -A slug=()
while IFS=$' \t' read -r shopt _; do
	slug+=(["${shopt}"]='')
done < <(shopt)
sets=()
while IFS='' read -r -d '' index; do
	sets+=("${index}")
	unset "slug[${index}]"
done < <(PS2='Select shell options to enable, ones not selected will be disabled.' cl-new -m -o "${!slug[@]}")
profile+=("shopt -s ${sets[*]}")
profile+=("shopt -u ${slug[*]}")





#
# Builtins
#
declare -A slug=()
while IFS=$' ' read -r _ builtin; do
	slug+=(["${builtin}"]='')
done < <(enable)
while IFS='' read -r -d '' index; do
	disables+=("${index}")
	unset "slug[${index}]"
done < <(PS2='Select shell options to disable.' cl-new -m -o "${!slug[@]}")
profile+=("enable -n ${disables[*]}")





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
profile+=("umask ${umask}")





#
# Miscelaneous
#
declare -A slug=(
	['Disable LD_PRELOAD']="declare -r LD_PRELOAD=''"
	['Harden LOGNAME']='declare -r LOGNAME'
	['Harden Bash history']="declare -r HISTFILE HISTSIZE='-1' HISTFILESIZE='-1' HISTIGNORE='' HISTCONTROL='ignoreboth'"
)
while IFS='' read -r -d '' index; do
	profile+=("${slug["${index}"]}")
done < <(PS2='Select miscelaneous configurations to apply' cl-new -m -o "${!slug[@]}")





#
# Apply
#
mapfile -t -d '' existing < <(find /etc/profile.d -type f -name 'linsec-profile-*.sh')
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
printf '%s' "${profile[@]}" >"/etc/profile.d/linsec-profile-$(date +%s).sh"
