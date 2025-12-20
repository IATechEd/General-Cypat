# Wilson's Hardening Script

## Script formatting

```
# ------------------------------------------------------------------------------
# --- 0. Header Formatting in the Script Looks Like This -----------------------
# ------------------------------------------------------------------------------




# ------------------------------------------------------------------------------
# --- 1. Five Newlines Between Every Section Like This -------------------------
# ------------------------------------------------------------------------------
## A minor step has two #'s like this
#
## Each grouping should have an empty comment seperating them like this (with the exception of the first immediate step after a header)
#
### A baby step has three #'s like this
```


## Files of the script

`main.sh` - The main script. Any other files aren't supposed to be ran directly and do NOT run the main script using the `source` command

`uh-oh-stinky.sh` - A script for recovery after the script was ran and broke something, although it's empty and not being worked on yet

`dealias.sh` - `source`d by the script at the start to secure a safe environment to prevent malicious wrappers

`vars.sh` - `source`d by the script at the start for environment `var`iables commonly used so that they're not as in the way as opposed to manually defining them in `main.sh`


## Directories of the script

`logs` - As implied, is a directory for storing logs made by the script, and only exists after a run of the script

`drop-in` - Drop-in/full copy configurations meant to override configurations. This directory is mostly populated with SystemD service override files, with a few exceptions

`echo-in` - Paste-at-the-end-of-a-file configurations only because overriding existing configurations for \(xyz\) service is too risky. 
