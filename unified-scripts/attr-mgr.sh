#!/bin/bash
#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
"source" ./.allrc





#
# Immutable and Append-only removal/restoration
#
options=("Remove" "Restore")
response=$(checklist "Action Required" "radiolist" "${options[@]}")
if [ "$response" == "Remove" ]; then
    echo "ℹ️: This'll take a moment, please wait a moment."
    #
    # Finds and removes immutable (i) attributes
    find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
    awk '$1 ~ /i/ { print $2 }' |\
    xargs -r chattr -i 2>/dev/null >>\
    "$logDir/logs/immutable-files.txt"
    #
    # Finds and removes append-only (a) attributes
    find / -xdev -type f -exec lsattr -d {} + 2>/dev/null |\
    awk '$1 ~ /a/ { print $2 }' |\
    xargs -r chattr -a 2>/dev/null >>\
    "$logDir/append-only-files.txt"
else
    cat ./logs/immutable-files.txt | while IFS= read -r filePath; do
        chattr +i "$filePath" && echo "✅: Restored immutable for ($filePath)"
    done
    cat ./logs/append-only-files.txt | while IFS= read -r filePath; do
        chattr +a "$filePath" && echo "✅: Restored append-only for ($filePath)"
    done
fi