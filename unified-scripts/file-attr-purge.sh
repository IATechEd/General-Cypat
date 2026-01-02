#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
'source' ./dealias.sh
#
# Source important environment variables
source ./vars.sh
#
# Verify permissions & Shell type
permissionCheck
shellCheck





echo "
	ℹ️: Finding and removing restrictions from files...
	ℹ️: This is required.
	ℹ️: This may take a moment..."
#
# Finds and removes immutable (i) and append-only (a) attributes, logging affected files
find / -xdev -type f -exec lsattr -d {} + 2>/dev/null | awk '$1 ~ /i/ { print $2 }' | xargs -r chattr -i 2>/dev/null >> "$logDir/immutable-files.txt"
find / -xdev -type f -exec lsattr -d {} + 2>/dev/null | awk '$1 ~ /a/ { print $2 }' | xargs -r chattr -a 2>/dev/null >> "$logDir/append-only-files.txt"
echo "
	✅: Lifted restrictions from restricted files
	(Logged to a log file for later restoration)
"