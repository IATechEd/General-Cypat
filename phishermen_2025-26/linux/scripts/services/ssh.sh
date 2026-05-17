#/usr/bin/env bash
#
# secure-ssh.sh
# A script to automate basic SSH hardening on Linux Mint/Ubuntu/Debian.
#
# DISCLAIMER:
# - Use at your own risk. Test on a VM or non-production system first.
# - Review and modify settings to fit your needs.
# ---------------------------------------------------------------------

set -euo pipefail

SSH_CONFIG="/etc/ssh/sshd_config"
BACKUP_SSH_CONFIG="/etc/ssh/sshd_config.bak.$(date +%F-%T)"

function check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "Please run this script as root (or with sudo)."
    exit 1
  fi
}

function ensure_openssh_installed() {
  echo "Checking if OpenSSH client or server is installed..."
  if ! dpkg -l | grep -qw openssh-server; then
    echo "OpenSSH server is not installed."
    exit 1
  fi
}

function backup_ssh_config() {
  echo "Backing up current SSH configuration to $BACKUP_SSH_CONFIG..."
  cp "$SSH_CONFIG" "$BACKUP_SSH_CONFIG"
}

function configure_ufw() {
  echo "Configuring UFW..."
  # Install ufw if not already installed
  apt-get install -y ufw

  # Allow SSH through UFW
  ufw allow OpenSSH

  # Enable UFW if not already enabled
  ufw --force enable
}

# Removing this functionality because it will be covered by baselines
function harden_ssh_config() {
  echo "Hardening SSH configuration..."

  # Disable root login
  sed -i 's/^#*\s*PermitRootLogin\s\+.*/PermitRootLogin no/' "$SSH_CONFIG"

  # Disable password authentication; assuming SSH keys are used
  sed -i 's/^#*\s*PasswordAuthentication\s\+.*/PasswordAuthentication no/' "$SSH_CONFIG"

  # Make sure public key authentication is enabled (uncomment if commented out)
  sed -i 's/^#*\s*PubkeyAuthentication\s\+.*/PubkeyAuthentication yes/' "$SSH_CONFIG"

  # Disable X11 forwarding if not needed
  sed -i 's/^#*\s*X11Forwarding\s\+.*/X11Forwarding no/' "$SSH_CONFIG"

  # Restrict SSH to protocol 2 only
  sed -i 's/^#*\s*Protocol\s\+.*/Protocol 2/' "$SSH_CONFIG"

  # Set LogLevel to VERBOSE for better logging
  sed -i 's/^#*\s*LogLevel\s\+.*/LogLevel VERBOSE/' "$SSH_CONFIG"

  # Restrict which users can SSH into the system (modify as needed)
  # Example: Allow only users 'admin' and 'developer'
  if ! grep -q "^AllowUsers" "$SSH_CONFIG"; then
    echo "AllowUsers admin developer" >> "$SSH_CONFIG"
  fi

  # Set maximum authentication attempts
  sed -i 's/^#*\s*MaxAuthTries\s\+.*/MaxAuthTries 3/' "$SSH_CONFIG"

  # Disable empty passwords
  sed -i 's/^#*\s*PermitEmptyPasswords\s\+.*/PermitEmptyPasswords no/' "$SSH_CONFIG"

  # Enable TCPKeepAlive
  sed -i 's/^#*\s*TCPKeepAlive\s\+.*/TCPKeepAlive yes/' "$SSH_CONFIG"

  # Disconnect idle sessions: interval = 300s, count = 0 (disconnect immediately after interval)
  if ! grep -q "^ClientAliveInterval" "$SSH_CONFIG"; then
    echo "ClientAliveInterval 300" >> "$SSH_CONFIG"
  else
    sed -i 's/^ClientAliveInterval.*/ClientAliveInterval 300/' "$SSH_CONFIG"
  fi

  if ! grep -q "^ClientAliveCountMax" "$SSH_CONFIG"; then
    echo "ClientAliveCountMax 0" >> "$SSH_CONFIG"
  else
    sed -i 's/^ClientAliveCountMax.*/ClientAliveCountMax 0/' "$SSH_CONFIG"
  fi

  # Use strong ciphers, MACs, and key exchange algorithms
  # (Use with caution - older clients may not support these)
  if ! grep -q "^Ciphers" "$SSH_CONFIG"; then
    echo "Ciphers aes256-ctr,aes192-ctr,aes128-ctr" >> "$SSH_CONFIG"
  else
    sed -i 's/^Ciphers.*/Ciphers aes256-ctr,aes192-ctr,aes128-ctr/' "$SSH_CONFIG"
  fi

  if ! grep -q "^MACs" "$SSH_CONFIG"; then
    echo "MACs hmac-sha2-512,hmac-sha2-256" >> "$SSH_CONFIG"
  else
    sed -i 's/^MACs.*/MACs hmac-sha2-512,hmac-sha2-256/' "$SSH_CONFIG"
  fi

  if ! grep -q "^KexAlgorithms" "$SSH_CONFIG"; then
    echo "KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256" >> "$SSH_CONFIG"
  else
    sed -i 's/^KexAlgorithms.*/KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256/' "$SSH_CONFIG"
  fi

  # Disable SSH tunneling if not required
  sed -i 's/^#*\s*AllowTcpForwarding\s\+.*/AllowTcpForwarding no/' "$SSH_CONFIG"

  # Disable GatewayPorts if not required
  sed -i 's/^#*\s*GatewayPorts\s\+.*/GatewayPorts no/' "$SSH_CONFIG"

  # Enable strict modes
  sed -i 's/^#*\s*StrictModes\s\+.*/StrictModes yes/' "$SSH_CONFIG"
}

# Unneed because we're not changing config in this script
function restart_ssh() {
  echo "Restarting SSH service to apply changes..."
  systemctl restart ssh
}

function finalize() {
  echo "SSH hardening script completed. Make sure to copy over related secured baselined files"
  echo "Please confirm all users who need SSH access have valid public keys."
}

#--- MAIN ----------------------------------------------------------------------

check_root
ensure_openssh_installed
backup_ssh_config
configure_ufw
finalize

exit 0
