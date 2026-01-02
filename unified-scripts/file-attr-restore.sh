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





if [[ -s ./logs/immutable-files.txt ]]; then
    for file in $(cat "./logs/immutable-files.txt"); do
        chattr +i "$file" && echo "✅: Restored immutable for ($file)"
    done
fi
if [[ -s ./logs/append-only-files.txt ]]; then
    for file in $(cat "./logs/append-only-files.txt"); do
        chattr +a "$file" && echo "✅: Restored append-only for ($file)"
    done
fi