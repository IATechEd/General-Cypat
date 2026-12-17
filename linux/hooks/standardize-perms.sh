#!/usr/bin/env bash





#
# Environment Setup
#
set -x -e -u -o pipefail
STRICT=0
MODE='all'
FIX=0
for arg in "${@}"; do
case "${arg}" in
	--staged) MODE=staged ;;
	--strict) STRICT=1 ;;
	--fix) FIX=1 ;;
	*)
		echo "E: unknown option: ${arg@Q}" >&2
		exit 1
		;;
	esac
done





#
# Standardize File Permissions
#
files=()
while IFS='' read -r -d '' path; do
	[[ $(stat -c %a "${path}") == 700 ]] || files+=("${path}")
done < <(
	if [[ ${MODE} == staged ]]; then
		git diff --name-only --cached -z --diff-filter=ACMRTUXB
	else
		git ls-files -z
	fi
)
((${#files[@]})) || exit 0
if ((FIX)); then
	chmod 700 "${files[@]}"
else
	printf '%s\0' "${files[@]}"
	((STRICT)) || exit 2
fi
