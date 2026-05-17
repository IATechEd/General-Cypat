#!/usr/bin/env bash
#
# secure-logging-auditing.sh
# A script to automate basic logging and auditing setup on Linux Mint/Ubuntu/Debian.
#
# DISCLAIMER:
# - Use at your own risk. Test on a non-production system first.
# - Review and modify settings to fit your environment.
# ---------------------------------------------------------------------

set -euo pipefail

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
SCRIPT_START=$(date +%F-%H-%M-%S)
SCRIPT_NAME="kernal"

AUDIT_RULES_FILE="/etc/audit/rules.d/99-secure.rules"
AUDIT_BACKUP="/etc/audit/audit.rules.bak.$(date +%F-%T)"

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

function check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root."
    exit 1
  fi
}

function fix_package_manager() {
  output "Ensuring package manager is healthy..."
  dpkg --configure -a 2>/dev/null || true
  apt-get --fix-broken install -y 2>/dev/null || true
}

function install_logging_packages() {
  output "Installing rsyslog, auditd, and logrotate if not already installed..."
  fix_package_manager
  apt-get update -y 1>/dev/null
  apt-get install -y rsyslog auditd logrotate 1>/dev/null
}

function enable_services() {
  output "Enabling and starting rsyslog and auditd services..."
  systemctl enable rsyslog
  systemctl start rsyslog
  systemctl enable auditd
  systemctl start auditd
}

function backup_audit_rules() {
  if [[ -f /etc/audit/audit.rules ]]; then
    cp -p /etc/audit/audit.rules "$AUDIT_BACKUP"
    output "Backed up current audit.rules to $AUDIT_BACKUP."
  fi
}

function configure_audit_rules() {
  output "Configuring basic audit rules..."

  # Create or overwrite our custom audit rules file
  cat <<EOF > "$AUDIT_RULES_FILE"
## Basic audit rules for critical system files and events

# Monitor changes to identity files
-w /etc/passwd -p wa -k identity_change
-w /etc/shadow -p wa -k identity_change
-w /etc/group  -p wa -k identity_change
-w /etc/gshadow -p wa -k identity_change

# Monitor modifications to sudoers
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope

# Monitor changes to system binaries and scripts
-w /usr/bin -p x -k bin_exec
-w /usr/sbin -p x -k bin_exec

# Monitor execution of privileged commands
-a always,exit -F arch=b64 -S execve -k exec_monitor
-a always,exit -F arch=b32 -S execve -k exec_monitor

# Monitor changes to cron and at jobs
-w /etc/crontab -p wa -k cron_change
-w /etc/cron.* -p wa -k cron_change
-w /var/spool/cron/ -p wa -k cron_change
-w /var/spool/at/ -p wa -k at_change

# Monitor changes to network configuration
-w /etc/hosts -p wa -k net_config
-w /etc/hostname -p wa -k net_config
-w /etc/resolv.conf -p wa -k net_config

# End of custom rules
EOF

  # Set proper permissions for the audit rules file
  chmod 600 "$AUDIT_RULES_FILE"
  chown root:root "$AUDIT_RULES_FILE"

  output "New audit rules written to $AUDIT_RULES_FILE."
}

function restart_auditd() {
  output "Restarting auditd to apply new rules..."
  systemctl restart auditd
}

function secure_log_permissions() {
  output "Securing log file permissions in /var/log..."
  chown -R root:adm /var/log
  chmod -R 750 /var/log
  output "Log file permissions secured."
}

function review_logrotate_settings() {
  output "Reviewing logrotate settings..."
  # Display current logrotate configuration for review
  grep -R "" /etc/logrotate.conf /etc/logrotate.d/
  output "Please review logrotate settings to ensure proper log retention and rotation."
}

function finalize() {
  output "Logging & Auditing configuration script completed."
  output "Review the new audit rules in $AUDIT_RULES_FILE."
  output "Check that rsyslog and auditd services are running with 'systemctl status rsyslog auditd'."
  output "Ensure log file permissions in /var/log are secure."
  output "Review logrotate settings for proper log retention."
  output "Consider setting up remote log forwarding or SIEM integration for centralized monitoring."
  output "Additional manual steps recommended:"
  output "1. Customize and expand audit rules to cover additional sensitive files or activities specific to your environment."
  output "2. Monitor audit logs regularly to detect suspicious activity."
  output "3. Secure log storage and backups to prevent tampering."
  output "4. Implement tamper-evident logging if required by your security policy."
}

#--- MAIN ----------------------------------------------------------------------

check_root
install_logging_packages
enable_services
backup_audit_rules
configure_audit_rules
restart_auditd
secure_log_permissions
review_logrotate_settings
finalize

exit 0