# Securing MySQL (3306)

## 1. Disable Remote MySQL Access

```bash

$ nano /etc/mysql/my.cnf

```

```ini

bind-address = 127.0.0.1

```

## 2. Disable Local Inline File

```bash

$ nano /etc/mysql/my.cnf

```

```ini

[mysqld]
local-infile = 0

```

## 3. Create Application-Specific User

```bash

$ sudo mysql -u root -p

```

```sql

mysql> CREATE USER 'myusr'@'localhost' IDENTIFIED BY 'password';
mysql> GRANT SELECT, INSERT, UPDATE, DELETE ON mydb.* TO 'myusr'@'localhost';
mysql> FLUSH PRIVILEGES;

```

## 4. Improve Security with mysql_secure_installation

```bash

$ mysql_secure_installation
# Answer "y" to all questions

```

## 5. Remove Anonymous User Accounts

```sql

mysql> DROP USER ''@'localhost';
mysql> DROP USER ''@'$(hostname)';

```

## 6. Remove Test Database

```sql

mysql> DROP DATABASE test;

```

## 7. Enforce Strong Passwords

```sql

SET GLOBAL validate_password_policy = STRONG;
SET GLOBAL validate_password_length = 12;

```

## 8. Limit User Privileges

```sql

mysql> REVOKE ALL PRIVILEGES ON *.* FROM 'myusr'@'localhost';
mysql> GRANT SELECT, INSERT ON mydb.* TO 'myusr'@'localhost';

```

## 9. Enable SSL Connections

```bash

$ nano /etc/mysql/my.cnf

```

```ini

[mysqld]
require_secure_transport = ON

```

## 10. Configure Firewall

```bash

$ sudo ufw allow from <trusted_ip> to any port 3306

```

## 11. Regularly Back Up Data

```bash

$ mysqldump -u root -p mydb > mydb_backup.sql

```

## 12. Monitor MySQL Logs

```bash

$ tail -f /var/log/mysql/error.log

```

## 13. Keep MySQL Updated

```bash

$ sudo apt update
$ sudo apt upgrade

```

## 14. Disable Unused Features

```bash

$ nano /etc/mysql/my.cnf

```

```ini

[mysqld]
query_cache_type = 0

```
