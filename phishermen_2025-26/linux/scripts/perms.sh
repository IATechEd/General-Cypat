#!/bin/bash

# Secure Permissions & ACL Hardening Script - Targeted Version
# This script specifically targets files and directories with concerning permissions like world-readable
# or having the SUID bit set, aiming to enhance system security without blanket changes.

# Log file for script activity
LOG="/var/log/secure_perms.log"

# Simple logging function
log() {
    echo "[$(date '+%F %T')] $1" | tee -a "$LOG"
}

# Must run as root (sudo).
if [[ $EUID -ne 0 ]]; then
    echo "Error: Please run this script as root or with sudo."
    exit 1
fi

# List of sensitive files to check
TARGET_FILES=(
    "/etc/passwd"
    "/etc/shadow"
    "/etc/group"
    "/etc/gshadow"
    "/etc/sudoers"
    "/etc/ssh/sshd_config"
)

# Function to check and correct permissions
check_and_fix_permissions() {
    for file in "${TARGET_FILES[@]}"; do
        if [[ -e $file ]]; then
            # Check permissions
            perms=$(stat -c "%a" "$file")
            owner=$(stat -c "%U" "$file")
            group=$(stat -c "%G" "$file")

            log "Checking $file: Permissions = $perms, Owner = $owner, Group = $group"

            # Correct permissions for sensitive files
            case "$file" in
                "/etc/passwd")
                    [[ "$perms" -ne 644 ]] && chmod 644 "$file" && log "Fixed permissions for $file to 644"
                    ;;
                "/etc/shadow")
                    [[ "$perms" -ne 640 ]] && chmod 640 "$file" && log "Fixed permissions for $file to 640"
                    ;;
                "/etc/group")
                    [[ "$perms" -ne 644 ]] && chmod 644 "$file" && log "Fixed permissions for $file to 644"
                    ;;
                "/etc/gshadow")
                    [[ "$perms" -ne 640 ]] && chmod 640 "$file" && log "Fixed permissions for $file to 640"
                    ;;
                "/etc/sudoers")
                    [[ "$perms" -ne 440 ]] && chmod 440 "$file" && log "Fixed permissions for $file to 440"
                    ;;
                "/etc/ssh/sshd_config")
                    [[ "$perms" -ne 600 ]] && chmod 600 "$file" && log "Fixed permissions for $file to 600"
                    ;;
                *)
                    log "No specific actions for $file."
                    ;;
            esac

            # Remove SUID bits if set
            if [[ $(stat -c "%a" "$file") -eq 4755 ]]; then
                chmod u-s "$file" && log "Removed SUID bit from $file."
            fi
        else
            log "Warning: $file does not exist."
        fi
    done
}

# Function to secure directories
secure_directories() {
    # Check common world-readable or writable directories
    # Note: /tmp and /var/tmp MUST be 1777 (sticky bit + world writable) for system to function
    for dir in /etc /var/log; do
        if [[ -d $dir ]]; then
            perms=$(stat -c "%a" "$dir")
            if [[ "$perms" -ge 777 ]]; then
                chmod 755 "$dir" && log "Fixed permissions for directory $dir to 755."
            fi
        fi
    done
    
    # Ensure /tmp and /var/tmp have correct permissions (1777 - sticky bit set)
    for tmpdir in /tmp /var/tmp; do
        if [[ -d $tmpdir ]]; then
            chmod 1777 "$tmpdir" && log "Set correct permissions for $tmpdir to 1777."
        fi
    done
}

log "Starting targeted secure permissions & ACL hardening script..."

# Run functions
check_and_fix_permissions
secure_directories

log "Targeted permissions hardening completed."
exit 0