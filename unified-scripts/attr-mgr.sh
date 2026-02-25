#!/usr/bin/env -S /usr/bin/bash --noprofile --norc
#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
. .allrc





#
# Immutable and Append-only removal/restoration
#
options=("remove" "restore")
response=$(checklist "Action Required" "radiolist" "${options[@]}")
if [[ "$response" == "remove" ]]; then
	echo "ℹ️: This'll take a moment, please wait a moment."
	#
	# Finds and removes immutable (i) attributes
	find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
		awk '$1 ~ /i/ { print $2 }' |\
		xargs -r chattr -i 2>/dev/null >>\
		"$log_dir/immutable-files.txt"
	#
	# Finds and removes append-only (a) attributes
	find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
		awk '$1 ~ /a/ { print $2 }' |\
		xargs -r chattr -a 2>/dev/null >>\
		"$log_dir/append-only-files.txt"
else
	cat "$log_dir/immutable-files.txt" | while IFS= read -r file_path; do
		chattr +i "$file_path" && echo "✅: Restored immutable for ($file_path)"
	done
	cat "$log_dir/append-only-files.txt" | while IFS= read -r file_path; do
		chattr +a "$file_path" && echo "✅: Restored append-only for ($file_path)"
	done
fi