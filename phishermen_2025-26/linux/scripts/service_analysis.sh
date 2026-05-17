#!/usr/bin/env bash
#
# list_untracked_services.sh
# 
# This script lists all loaded services and shows any that are NOT
# in the predefined 'standard_services' array.

# 1. Define your standard/essential services here:
standard_services=(
  "accounts-daemon.service"
  "alsa-restore.service"
  "blk-availability.service"
  "casper-md5check.service"
  "console-setup.service"
  "cron.service"
  "dbus.service"
  "irqbalance.service"
  "kerneloops.service"
  "keyboard-setup.service"
  "kmod-static-nodes.service"
  "ldconfig.service"
  "lightdm.service"
  "lvm2-monitor.service"
  "NetworkManager-wait-online.service"
  "NetworkManager.service"
  "plymouth-quit-wait.service"
  "plymouth-read-write.service"
  "plymouth-start.service"
  "polkit.service"
  "rsyslog.service"
  "rtkit-daemon.service"
  "setvtrgb.service"
  "systemd-binfmt.service"
  "systemd-journal-catalog-update.service"
  "systemd-journal-flush.service"
  "systemd-journald.service"
  "systemd-logind.service"
  "systemd-modules-load.service"
  "systemd-random-seed.service"
  "systemd-remount-fs.service"
  "systemd-resolved.service"
  "systemd-sysctl.service"
  "systemd-sysusers.service"
  "systemd-timesyncd.service"
  "systemd-tmpfiles-setup-dev-early.service"
  "systemd-tmpfiles-setup-dev.service"
  "systemd-tmpfiles-setup.service"
  "systemd-udev-trigger.service"
  "systemd-udevd.service"
  "systemd-update-done.service"
  "systemd-update-utmp.service"
  "systemd-user-sessions.service"
  "ubuntu-system-adjustments.service"
  "udisks2.service"
  "ufw.service"
  "upower.service"
  "user-runtime-dir@1000.service"
  "user@1000.service"
)

# 2. Grab all currently loaded .service units (ignoring extras like .socket or .mount)
all_services=$(systemctl list-units --type=service --no-pager --no-legend | awk '{print $1}')

echo "Services not in the standard_services array:"
echo "--------------------------------------------"

# 3. Loop through each service and check if it is in the standard list
for svc in $all_services; do
  in_list=false
  
  # Compare this service against each service in standard_services
  for standard_svc in "${standard_services[@]}"; do
    if [[ "$svc" == "$standard_svc" ]]; then
      in_list=true
      break
    fi
  done

  # If not found in standard_services, display it
  if [[ "$in_list" == false ]]; then
    echo "$svc"
  fi
done
