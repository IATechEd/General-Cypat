# Securing FTP/SFTP

### 1. Use SFTP
Ensure you are using SFTP instead of FTP.

### 2. Disable Anonymous Access
Prevent anonymous users from accessing the server.
```bash
$ /etc/vsftpd.conf
```
```ini
anonymous_enable=ON
local_enable=YES
write_enable=YES
chroot_local_user=YES
```

### 3. Set User Permissions
Limit user access to only necessary directories.
