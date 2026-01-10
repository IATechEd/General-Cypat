#!/bin/bash
#
# Environment Setup & Logging
#
# Source alias-masking functions for security & convenience
'source' ./dealias.sh
#
# Source important environment variables
source ./vars.sh





if [[ -s ./logs/immutable-files.txt ]]; then
    cat ./logs/immutable-files.txt | while IFS= read -r filePath; do
        chattr +i "$filePath" && echo "✅: Restored immutable for ($filePath)"
    done
fi
if [[ -s ./logs/append-only-files.txt ]]; then
    cat ./logs/append-only-files.txt | while IFS= read -r filePath; do
        chattr +a "$filePath" && echo "✅: Restored append-only for ($filePath)"
    done
fi