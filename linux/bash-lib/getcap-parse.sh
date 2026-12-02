#!/usr/bin/env bash
# "${buf% *}"	| Filepath
# "${buf##* }"	| Capabilities
getcap-parse() {
	local buf line
	while IFS='' read -r -d $'\n' line; do
		buf+="${buf:+$'\n'}${line}"
		if [[ -e ${buf% *} && -e ${buf} ]]; then
			getcap-parse < <(getcap "${buf}" "${buf% *}")
		elif [[ -e ${buf% *} ]]; then
			printf '%s\0' "${buf% *}" "${buf##* }"
			buf=''
		fi
	done
	if [[ -n ${buf} ]]; then
		printf '%s\0' "${buf% *}" "${buf##* }"
	fi
}
export -f getcap-parse
