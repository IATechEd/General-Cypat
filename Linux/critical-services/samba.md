# Securing Samba

## 1. Limit Access to Shares

Restrict access to specific users or groups in your Samba configuration file.

```bash

$ sudo nano /etc/samba/smb.conf

```

```ini

[shared]
   path = /path/to/share
   valid users = user1, user2

```

## 2. Disable Guest Access

Prevent guest access to shares.

```bash

$ sudo nano /etc/samba/smb.conf

```

```ini

[global]
guest account = nobody
guest only = no
valid users = <samba_user, and/or me>
invalid users =
usershare allow guests = no

```
