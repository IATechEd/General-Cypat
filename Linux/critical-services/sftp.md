# Securing FTP/SFTP

## 1. Use SFTP

Prefer SFTP (OpenSSH) over FTP where possible. If you must run `vsftpd`, harden it:

## 2. Disable Anonymous Access

Prevent anonymous users from accessing the server.

```bash

$ sudo nano /etc/vsftpd.conf

```

```ini

anonymous_enable=NO
local_enable=YES
write_enable=YES
chroot_local_user=YES
chroot_list_enable=NO

```

## 3. Set User Permissions

Limit user access to only necessary directories.

## 4. Force Secure Transfers

```ini

ssl_enable=YES
allow_anon_ssl=NO
require_ssl_reuse=NO
force_local_data_ssl=YES
force_local_logins_ssl=YES
ssl_tlsv1=NO

```

## 5. Restrict Idle Connections

```ini

idle_session_timeout=600
data_connection_timeout=300
max_clients=10
max_per_ip=3

```
