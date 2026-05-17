#!/usr/bin/env bash
#
# secure-firewall-network.sh
# A script to automate basic firewall (UFW) setup and network-hardening steps
# on Linux Mint / Ubuntu / Debian.
#
# DISCLAIMER:
# - Review carefully before running in production.
# - Some sysctl changes might conflict with specific use-cases (e.g., if you
#   need IPv4 forwarding).
# - Test on a non-production environment first.
# ---------------------------------------------------------------------

set -euo pipefail

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
SCRIPT_START=$(date +%F-%H-%M-%S)
SCRIPT_NAME="firewall_network"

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

function install_ufw() {
  output "Installing UFW if not already installed..."
  fix_package_manager
  apt-get update -y 1>/dev/null
  apt-get install -y ufw 1>/dev/null
}

function config_ufw_default() {
  output "Configuring UFW default policies..."
  # Deny all incoming connections, allow all outgoing connections
  ufw default deny incoming
  ufw default allow outgoing
}

function enable_ufw() {
  output "Enabling UFW firewall..."
  # UFW might prompt for confirmation, so force yes (-f) to bypass
  ufw --force enable

  # Set logging level to 'medium' (other options: off, low, medium, high, full)
  ufw logging medium
}

# Function to check and enforce ASLR
check_aslr() {
    echo "Checking ASLR settings..."
    aslr_value=$(cat /proc/sys/kernel/randomize_va_space)
    if [[ "$aslr_value" -ne 2 ]]; then
        echo "Setting ASLR to full (2)..."
        echo "kernel.randomize_va_space=2" | tee -a /etc/sysctl.conf
        sysctl -p
    else
        echo "ASLR is already fully enabled."
    fi
}

# Function to configure AppArmor
configure_apparmor() {
    echo "Checking AppArmor status..."
    if command -v aa-status &>/dev/null; then
        if aa-status; then
            echo "AppArmor is running. Please check profiles in /etc/apparmor.d/."
        else
            echo "AppArmor is not fully running."
        fi
    else
        echo "Installing AppArmor..."
        apt-get install -y apparmor
    fi
}

# Function to configure SELinux
configure_selinux() {
    echo "Checking SELinux status..."
    if sestatus | grep -q "enabled"; then
        echo "SELinux is already enabled."
    else
        echo "Installing SELinux..."
        apt-get install -y selinux-basics selinux-policy-default
        selinux-config-enforcing
        echo "Rebooting to apply SELinux settings..."
        reboot
    fi
}

# Function to check kernel lockdown
check_lockdown() {
    echo "Checking Kernel Lockdown status..."
    if [[ -f /sys/kernel/security/lockdown ]]; then
        lockdown_status=$(cat /sys/kernel/security/lockdown)
        echo "Current lockdown mode: $lockdown_status"
    else
        echo "Kernel lockdown interface not found. Your kernel may not support lockdown."
    fi
}

# Function to enable Secure Boot (manual instruction)
enable_secure_boot() {
    echo "Please enable Secure Boot in BIOS/UEFI settings."
}

# Function to restrict module loading
restrict_module_loading() {
    echo "Restricting kernel module loading for specific modules..."
    # Example: Prevent loading of certain modules by blacklisting them
    # Adjust or add lines below as necessary for your environment.
    echo "install usb-storage /bin/true" >> /etc/modprobe.d/blacklist.conf
    echo "install floppy /bin/true" >> /etc/modprobe.d/blacklist.conf
    # Note: Blacklisting modules prevents their loading but is not a comprehensive module loading restriction.
}

function finalize() {
  output "Firewall & network protections script completed."
  echo "UFW status:"
  ufw status verbose

  echo "Review sysctl settings with, for example:"
  echo "  sysctl -a | grep 'net.ipv4'"
  echo "If kernel parameters changed significantly, consider a reboot."
}

#--- MAIN ----------------------------------------------------------------------

check_root
install_ufw
config_ufw_default
enable_ufw
finalize

exit 0

