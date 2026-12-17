#!/usr/bin/env bash





#
# Environment Setup
#
mapfile -t shells < <(grep -E '^/' /etc/shells)
#
# Compile vanity tags for display in checklists
# Create reverse-lookup associative array for matching backwards-matching from vanity to IDs
# Note: the acceptance of system users returns 0 ((falsy)), so it is inverted to match the expected behavior
confirm 'Include system users'
include_sys_users="${?}"
declare -A reverse_lookup
for entry in "${passwd_arr[@]}"; do
	IFS=':' read -r -d $'\n' user _ uid gid _ _ shell <<<"${entry}"
	((include_sys_users)) || [[ "${shell}" =~ /(nologin|false)$ ]] && continue
	user_vanities+=("$(id -- "${user}") sh=${shell@Q}")
	reverse_lookup["${user_vanities["$((${#user_vanities[@]} - 1))"]}"]="${user}"
done
for entry in "${groups_arr[@]}"; do
	IFS=':' read -r -d $'\n' group _ gid _ <<<"${entry}"
	group_vanities+=("gid=${gid}(${group})")
	reverse_lookup["${group_vanities["$((${#group_vanities[@]} - 1))"]}"]="${group}"
done





#
# Prompting
#
mapfile -t -d '' selections < <(PS2='Select users to modify' cl-new -m -o "${user_vanities[@]}")
for selection in "${selections[@]}"; do
	declare -A index=()
	choices=(
		'Delete user'
		'Lock user'
		'Remove password'
		'Set manual password'
		'Set random password'
		'Expire password'
		'Change shell'
		'Change UID'
		'Change GID'
		'Change supplementary groups'
	)
	for choice in "${!choices[@]}"; do
		declare index["${choice}"]=0
	done
	mapfile -t -d '' selections_2 < <(PS2='Modifying user: '"${selection}" cl-new -m -o "${choices[@]}")
	for selection_2 in "${selections_2[@]}"; do
		index["${selection_2}"]=1
	done
	if ((index['Delete user'] && ${#selections_2[@]} > 1)); then
		log e 'users.sh: [Delete] is mutually exclusive with all other options.'
		log i "users.sh: skipping all processing (as a result of the above error) for user: ${selection@Q}"
		continue
	elif ((index['Remove password'] && (index['Set manual password'] + index['Set random password']))); then
		log e 'users.sh: [Remove password] is mutually exclusive with [Set manual/random password].'
		log i "users.sh: skipping all processing (as a result of the above error) for user: ${selection@Q}"
		continue
	elif ((index['Set random password'] && index['Set manual password'])); then
		log e 'users.sh: [Set manual/random password] are mutually exclusive with eachother.'
		log i "users.sh: skipping all processing (as a result of the above error) for user: ${selection@Q}"
		continue
	fi
	user="${reverse_lookup["${selection}"]}"
	if ((index['Delete user'])); then
		[[ ${user} == "$(logname)" || ${user} == 'root' ]] &&
			confirm "Are you really sure you want to delete ${user@Q}?" &&
			userdel -r -f "${user}"
	fi
	if ((index['Lock user'])); then
		if [[ ${user} == "$(logname)" || ${user} == root ]]; then
			confirm "Are you really sure you want to lock ${user@Q}" &&
			passwd "${user}" -l
		else
			passwd "${user}" -l
		fi
	fi
	if ((index['Remove password'])); then
		passwd "${user}" -d
	fi
	if ((index['Set manual password'])); then
		passwd "${user}"
	fi
	if ((index['Set random password'])); then
		symbols="$(tr < /dev/random --complement --delete '[0-9!@#$%^&*()[]{};,.`~]' | head -c 6)"
		alnums_1="$(mktemp XXXX --dry-run)"
		alnums_2="$(mktemp XXXX --dry-run)"
		rng_passwd="${symbols:0:3}${alnums_1,,}${alnums_2^^}${symbols:3:3}"
		echo "${user}:${rng_passwd}"
		chpasswd <<<"${user}:${rng_passwd}"
	fi
	if ((index['Expire password'])); then
		passwd -e "${user}"
	fi
	if ((index['Change shell'])); then
		unset shell
		shell="$(PS2="Pick the new shell for user: ${user@Q}" cl-new "${shells[@]}")"
		usermod -s "${shell}" "${user}"
	fi
	if ((index['Change UID'])); then
		unset uid
		until
			[[ ${uid} =~ ^[0-9]+$ ]] &&
			! id -n -u "${uid}" &>/dev/null
		do
			read -e -r -p 'Enter the new UID: ' uid
		done
		usermod -u "${uid}" "${user}"
	fi
	if ((index['Change GID'])); then
		unset primary_group
		primary_group="${reverse_lookup["$(PS2="Select the new primary group for ${user@Q}" cl-new -o "${group_vanities[@]}")"]}"
		usermod -g "${primary_group}" "${user}"
	fi
	if ((index['Change supplementary groups'])); then
		unset supplementary_groups selections_3
		mapfile -t -d '' selections_3 < <(PS2="Select new supplementary groups for ${user@Q}" cl-new -m -o "${group_vanities[@]}")
		for selection_3 in "${selections_3[@]}"; do
			supplementary_groups+=("${reverse_lookup["${selection_3}"]}")
		done
		supplementary_groups="${supplementary_groups[*]}"
		((${#supplementary_groups})) && usermod -G "${supplementary_groups// /,}" "${user}"
	fi
done
