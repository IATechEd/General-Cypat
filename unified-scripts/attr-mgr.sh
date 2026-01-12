#!/bin/bash
#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
"source" ./dealias.sh





#
# Immutable and Append-only removal/restoration
#
options=("Remove" "Restore")
response=$(checklist "Action Required" "radiolist" "${options[@]}")
if [ "$response" == "Remove" ]; then
	echo "
		ℹ️: Finding and removing restrictions from files...
		ℹ️: This is required.
		ℹ️: This may take a moment..."
	#
	# Finds and removes immutable (i) attributes
	find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
		awk '$1 ~ /i/ { print $2 }' |\
		xargs -r chattr -i 2>/dev/null >>\
		"./logs/immutable-files.txt"
	#
	# Finds and removes append-only (a) attributes
	find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
		awk '$1 ~ /a/ { print $2 }' |\
		xargs -r chattr -a 2>/dev/null >>\
		"./logs/append-only-files.txt"
else
	if [ -s ./logs/immutable-files.txt ]; then
		cat ./logs/immutable-files.txt | while IFS= read -r filePath; do
			chattr +i "$filePath" &&\
			echo "✅: Restored immutable for ($filePath)"
		done
	fi
	if [ -s ./logs/append-only-files.txt ]; then
		cat ./logs/append-only-files.txt | while IFS= read -r filePath; do
			chattr +a "$filePath" &&\
			echo "✅: Restored append-only for ($filePath)"
		done
	fi
fi