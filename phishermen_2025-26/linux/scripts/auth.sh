#!/bin/bash
set -euo pipefail

# --------------------------- CONFIG ---------------------------

NEW_PASSWORD="CyberSecure123!"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

USERS_FILE=""
ADMINS_FILE=""

[[ -f "$SCRIPT_DIR/users.txt" ]]   && USERS_FILE="$SCRIPT_DIR/users.txt"
[[ -f "$SCRIPT_DIR/../users.txt" ]] && USERS_FILE="$SCRIPT_DIR/../users.txt"

[[ -f "$SCRIPT_DIR/admins.txt" ]]   && ADMINS_FILE="$SCRIPT_DIR/admins.txt"
[[ -f "$SCRIPT_DIR/../admins.txt" ]] && ADMINS_FILE="$SCRIPT_DIR/../admins.txt"

if [[ -z "$USERS_FILE" || -z "$ADMINS_FILE" ]]; then
    echo "ERROR: users.txt or admins.txt not found."
    echo "Supply these files in the script directory or its parent."
    echo "One user per line."
    exit 1
fi

# --------------------------- ROOT CHECK ---------------------------

if [[ $EUID -ne 0 ]]; then
    echo "Please run as root."
    exit 1
fi

# --------------------------- CURRENT USER ---------------------------

CURRENT_USER="$(logname 2>/dev/null || whoami)"

# --------------------------- LOAD FILES ---------------------------

mapfile -t USERS  < "$USERS_FILE"
mapfile -t ADMINS < "$ADMINS_FILE"

# --------------------------- BUILD ALLOWLIST ---------------------------

ALLOWED_USERS=("${USERS[@]}" "${ADMINS[@]}" "$CURRENT_USER" "root")

# --------------------------- HELPERS ---------------------------

is_allowed() {
    local u="$1"
    for a in "${ALLOWED_USERS[@]}"; do
        [[ "$u" == "$a" ]] && return 0
    done
    return 1
}

is_admin() {
    local u="$1"
    for a in "${ADMINS[@]}"; do
        [[ "$u" == "$a" ]] && return 0
    done
    return 1
}

set_password() {
    local u="$1"
    echo "$u:$NEW_PASSWORD" | chpasswd
}

set_groups() {
    local u="$1"
    if is_admin "$u"; then
        usermod -aG sudo,adm "$u"
    else
        deluser "$u" sudo 2>/dev/null || true
        deluser "$u" adm 2>/dev/null || true
    fi
}

# --------------------------- USER ENUMERATION ---------------------------

mapfile -t SYSTEM_USERS < <(awk -F: '$3 >= 1000 && $1 != "nobody" { print $1 }' /etc/passwd)

# --------------------------- APPLY CHANGES ---------------------------

# First, check if there are allowed users not in the system
echo "Checking for authorized users not yet on the system..."
for allowed in "${USERS[@]}" "${ADMINS[@]}"; do
    if ! id "$allowed" &>/dev/null; then
        echo "Authorized user '$allowed' not found on system."
        read -p "Do you want to create user $allowed? (y/N): " confirm
        if [[ "$confirm" =~ ^[Yy]$ ]]; then
            adduser --disabled-password --gecos "" "$allowed"
            echo "Created user: $allowed"
            set_password "$allowed"
            set_groups "$allowed"
            echo "Configured new user: $allowed"
        fi
    fi
done

# Now process existing system users
for user in "${SYSTEM_USERS[@]}"; do

    # HARD SKIP CURRENT USER
    if [[ "$user" == "$CURRENT_USER" ]]; then
        echo "Skipping current user: $user"
        continue
    fi

    if is_allowed "$user"; then
        echo "Configuring authorized user: $user"
        set_password "$user"
        set_groups "$user"
    else
        read -p "$user appears to be unauthorized. Do you want to delete user $user? (y/N): " confirm
        if [[ "$confirm" =~ ^[Yy]$ ]]; then
            deluser --remove-home "$user"
        else
            echo "Skipping deletion of user: $user"
        fi
    fi

done

echo "User auditing completed safely."
