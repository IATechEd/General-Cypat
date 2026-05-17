#!/usr/bin/env bash
#
# remove-unneeded-software.sh
# A script to automate removal of prohibited or unneeded software and PPAs on Linux Mint/Ubuntu/Debian.
#
# DISCLAIMER:
# - Use at your own risk. Test on a non-production system first.
# - Review and modify package lists and repository removal logic to fit your needs.
# ---------------------------------------------------------------------

set -euo pipefail

# Define a list of prohibited or unneeded packages to remove.
PROHIBITED_PACKAGES=(
  "nmap" "hydra" "john" "ophcrack" "snort" "wireshark"
  # Add additional packages as needed.
)

# Define patterns of repositories to remove (files in /etc/apt/sources.list.d)
REPO_PATTERNS=(
  "*fedorarepo*" "*tor*" "*persepolis*"
  # Add more patterns to match unwanted repos.
)

function check_root() {
  if [[ "$EUID" -ne 0 ]]; then
    echo "Please run this script as root (or with sudo)."
    exit 1
  fi
}

function fix_package_manager() {
  echo "Ensuring package manager is healthy..."
  dpkg --configure -a 2>/dev/null || true
  apt-get --fix-broken install -y 2>/dev/null || true
}

function update_repositories() {
  echo "Updating package repositories..."
  fix_package_manager
  apt-get update -y
}

function remove_packages() {
  echo "Removing prohibited or unneeded software..."
  for pkg in "${PROHIBITED_PACKAGES[@]}"; do
    if dpkg -l "$pkg" &> /dev/null; then
      echo "Purging package: $pkg"
      apt-get purge -y "$pkg" || echo "Failed to remove $pkg; it may not be installed."
    else
      echo "Package $pkg is not installed, skipping."
    fi
  done
}

function remove_extra_repos() {
  echo "Removing unwanted repository files..."
  for pattern in "${REPO_PATTERNS[@]}"; do
    for repo_file in /etc/apt/sources.list.d/$pattern; do
      if [[ -f "$repo_file" ]]; then
        echo "Removing repository file: $repo_file"
        rm -f "$repo_file"
      fi
    done
  done
}

function cleanup_system() {
  echo "Cleaning up residual packages and cache..."
  apt-get autoremove -y
  apt-get autoclean -y
}

function finalize() {
  echo "Removal of prohibited or unneeded software completed."
  echo "Consider running 'sudo apt-get update' again to refresh package lists."
}

#--- MAIN ----------------------------------------------------------------------

check_root
update_repositories
remove_packages
remove_extra_repos
cleanup_system
finalize

exit 0


