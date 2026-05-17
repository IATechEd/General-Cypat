

## Securing PostgreSQL

### 1. Configure pg_hba.conf
Restrict access to the database by editing the PostgreSQL host-based authentication file.
```bash
$ sudo nano /etc/postgresql/<version>/main/pg_hba.conf
```
```plaintext
# Example: only allow local connections
host    all             all             127.0.0.1/32            md5
```

### 2. Use Strong Passwords
Ensure all user accounts have strong passwords.

### 3. Enable SSL Connections
Require SSL for connections.
```bash
$ sudo nano /etc/postgresql/<version>/main/postgresql.conf
```
```plaintext
ssl = on
```

### 4. Regular Backups
Implement a backup strategy using `pg_dump`.

## Securing SSH

### 1. Disable Root Login
Prevent direct root access.
```bash
$ sudo nano /etc/ssh/sshd_config
```
```plaintext
PermitRootLogin no
```

### 2. Change Default SSH Port
Change the default SSH port from 22 to something less common.
```plaintext
Port 2222
```

### 3. Use Key-Based Authentication
Disable password authentication and use SSH keys instead.
```plaintext
PasswordAuthentication no
```