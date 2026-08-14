# Securing PostgreSQL

## 1. Configure pg_hba.conf

Restrict access to the database by editing the PostgreSQL host-based authentication file.

```bash

$ sudo nano /etc/postgresql/<version>/main/pg_hba.conf

```

```plaintext

# Example: only allow local connections

host    all             all             127.0.0.1/32            scram-sha-256

```

## 2. Use Strong Passwords

Ensure all user accounts have strong passwords.

## 3. Enable SSL Connections

Require SSL for connections.

```bash

$ sudo nano /etc/postgresql/<version>/main/postgresql.conf

```

```plaintext

ssl = on

```

## 4. Regular Backups

Implement a backup strategy using `pg_dump`.
