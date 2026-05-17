#!/usr/bin/env bash
#
# secure-base-os.sh
# A script to automate basic OS-level hardening on Linux Mint or Ubuntu/Debian-based systems.
# ---------------------------------------------------------------------
# DISCLAIMER:
# - Use at your own risk. Test on a VM or non-production system first.
# - Adjust the script to your environment (particularly package removal steps).
# - Some commands may prompt for user interaction or confirmation (e.g., apt).

# Exit on errors, and treat unset variables as errors
set -euo pipefail

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
SCRIPT_START=$(date +%F-%H-%M-%S)
SCRIPT_NAME="os"

#--- FUNCTIONS ----------------------------------------------------------------

function check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "Please run this script as root (or with sudo)."
    exit 1
  fi
}

function output() {
  echo -e "$1\n" | tee -a "${SCRIPT_DIR}/${SCRIPT_NAME}.log.${SCRIPT_START}"
}

function fix_package_manager() {
  output "Ensuring package manager is healthy..."
  dpkg --configure -a 2>/dev/null || true
  apt-get --fix-broken install -y 2>/dev/null || true
}

function fix_apt_sources() {
  output "Fixing APT sources configuration..."
  
  # Fix /tmp permissions first - APT needs to create temp files
  output "Ensuring /tmp has proper permissions for APT..."
  chmod 1777 /tmp 2>/dev/null || output "Warning: Could not set /tmp permissions"
  
  # Detect distribution details
  if [ -f /etc/lsb-release ]; then
    source /etc/lsb-release
  fi
  
  # Detect Linux Mint codename
  MINT_CODENAME=$(grep CODENAME /etc/linuxmint/info 2>/dev/null | cut -d'=' -f2 | tr -d '"' || echo "")
  
  # Detect Ubuntu base codename
  UBUNTU_CODENAME=$(lsb_release -cs 2>/dev/null || echo "noble")
  
  # Verify we got valid data
  if [ -z "$UBUNTU_CODENAME" ]; then
    output "Warning: Could not detect Ubuntu codename. Defaulting to 'noble'"
    UBUNTU_CODENAME="noble"
  fi
  
  # If running Linux Mint, get the Ubuntu base
  if [ -n "$MINT_CODENAME" ]; then
    # Map Mint version to Ubuntu base
    case "$MINT_CODENAME" in
      zara|betsy) UBUNTU_CODENAME="noble" ;;  # Mint 22.x -> Ubuntu 24.04
      wilma|virginia) UBUNTU_CODENAME="jammy" ;;  # Mint 21.x -> Ubuntu 22.04
      *) 
        output "Warning: Unknown Mint codename '$MINT_CODENAME'. Using detected Ubuntu base."
        UBUNTU_CODENAME=$(lsb_release -cs 2>/dev/null || echo "noble")
        ;;
    esac
    
    output "Detected Linux Mint $MINT_CODENAME (Ubuntu base: $UBUNTU_CODENAME)"
    
    # Check if sources file exists before backing up
    if [ -f /etc/apt/sources.list.d/official-package-repositories.list ]; then
      cp /etc/apt/sources.list.d/official-package-repositories.list \
         /etc/apt/sources.list.d/official-package-repositories.list.bak.$(date +%F-%T) 2>/dev/null || {
        output "Warning: Could not backup existing sources file"
      }
    fi
    
    # Write proper Linux Mint sources
    cat > /etc/apt/sources.list.d/official-package-repositories.list << EOF
# Linux Mint official repositories
deb http://packages.linuxmint.com ${MINT_CODENAME} main upstream import backport

# Ubuntu base repositories
deb http://archive.ubuntu.com/ubuntu ${UBUNTU_CODENAME} main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu ${UBUNTU_CODENAME}-updates main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu ${UBUNTU_CODENAME}-backports main restricted universe multiverse
deb http://security.ubuntu.com/ubuntu/ ${UBUNTU_CODENAME}-security main restricted universe multiverse
EOF
    
    if [ $? -eq 0 ]; then
      output "APT sources file updated successfully"
    else
      output "Error: Failed to write APT sources file"
      return 1
    fi
  else
    # Standard Ubuntu/Debian
    output "Detected Ubuntu/Debian: $UBUNTU_CODENAME"
    output "Skipping APT sources fix (not Linux Mint)"
  fi
  
  output "Running apt update..."
  if apt-get update -y 2>&1 | tee -a "${SCRIPT_DIR}/${SCRIPT_NAME}.log.${SCRIPT_START}"; then
    output "APT update completed successfully"
  else
    output "Warning: APT update encountered errors"
    return 1
  fi
}

function update_upgrade() {
  output "Updating and upgrading system packages..."
  fix_package_manager
  fix_apt_sources
  apt-get upgrade -y
}

function disable_automatic_login() {
  if [ -f /etc/lightdm/lightdm.conf ]; then
      sed -i 's/^autologin-guest=.*/#autologin-guest=false' /etc/lightdm/lightdm.conf
      sed -i 's/^autologin-user=.*/#autologin-user=/' /etc/lightdm/lightdm.conf
  fi
}

function enable_unattended_upgrades() {
  output "Installing and configuring unattended-upgrades..."
  
  # Check if package exists before trying to install
  if apt-cache show unattended-upgrades &>/dev/null; then
    sudo add-apt-repository main
    apt-get install -y unattended-upgrades 1>/dev/null
    dpkg-reconfigure -plow unattended-upgrades
  else
    output "Warning: unattended-upgrades package not available in repositories."
    output "Skipping automatic updates configuration."
    output "You may need to enable Ubuntu repositories or configure updates manually."
    output "If you're on Linux Mint, consider enabling the 'main' repository via the Update Manager, then run the \"mintupdate\" tool."
  fi
  # Alternatively, you can copy in a pre-set 50unattended-upgrades config file here
}

function configure_auto_updates() {
  output "Configuring system to check for updates automatically..."
  echo 'APT::Periodic::Update-Package-Lists "1";' > /etc/apt/apt.conf.d/20auto-upgrades
  echo 'APT::Periodic::Unattended-Upgrade "1";' >> /etc/apt/apt.conf.d/20auto-upgrades
  echo 'APT::Periodic::Download-Upgradeable-Packages "1";' >> /etc/apt/apt.conf.d/20auto-upgrades
  echo 'APT::Periodic::AutocleanInterval "7";' >> /etc/apt/apt.conf.d/20auto-upgrades
}

function apt_autoclean_autoremove() {
  output "Cleaning up leftover packages and caches..."
  apt-get autoremove -y 1>/dev/null
  apt-get autoclean -y 1>/dev/null
}

function finalize() {
  output "Script is done. Consider rebooting if the kernel was upgraded."
  output "After reboot, review system functionality and logs for any issues."
  output "You still need to:"
  output "1. Remove unneeded software"
  output "2. Remove malicious tools"
  output "Both of the above can be done with 'sudo apt-get purge -y <tool>'."
  output "Check important files (etc. /etc/hosts)"
}

#--- MAIN ----------------------------------------------------------------------

check_root

# 1. System update & upgrade
update_upgrade

# Disable automatic login
disable_automatic_login

# 4. Enable unattended upgrades
enable_unattended_upgrades

# 5. Configure automatic updates
configure_auto_updates

# 9. Cleanup
apt_autoclean_autoremove

# 10. Finish up
finalize

exit 0
