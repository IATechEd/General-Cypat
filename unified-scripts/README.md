# The Grand Hardening Script

## Files of the script

`main.sh` - The main script. Any other files aren't supposed to be ran directly and do NOT run the main script using the `source` command

`file-attr-purge.sh` - Remove file attributes which restrict even the root user from modifications to a file, most notably the immutable attribute and the append-only attribute.

`file-attr-restore.sh` - The inverse of the above.

`forensics.sh` - Collect data which a script cannot safely act on by itself without risk. (i.e. POSSIBLY compromised binaries, or PAM configurations.)

`uh-oh-stinky.sh` - A script for recovery after the script was ran and broke something, although it's empty and not being worked on yet

`dealias.sh` - `source`d by the script at the start to secure a safe environment to prevent malicious wrappers

`vars.sh` - `source`d by the script at the start for environment `var`iables commonly used so that they're not as in the way as opposed to manually defining them in `main.sh`

## Directories of the script

`logs` - As implied, is a directory for storing logs made by the script, and only exists after a run of the script

`general-confs` - A directory of general configuration files, whether it be for faillock, login.defs, a sysctl drop-in configuration, whatever.

`systemd-overrides` - Self-explanatory. A directory of systemd drop-in configurations for certain services.

`service-scripts` - Self-explanatory. A directory of scripts for hardening individual services

=========================================
Successfully tested on Mint, Ubuntu
Failed on Kali