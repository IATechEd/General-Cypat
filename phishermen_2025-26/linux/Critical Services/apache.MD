# Securing Apache

### 1. Config stuff
Note: Some of this content may already be in the config file. Analyse the file before making changes.
```
$ nano /etc/apache2/apache2.conf

# Hide the Apache Version
ServerSignature Off
ServerTokens Prod

# Set the Timeout to appropriate time
Timeout 45

# Disable directory listing
<Directory /var/www/html>
    Options -Indexes
</Directory>

# Limit Request Methods
<LimitExcept GET POST>
    Deny from all
</LimitExcept>

# Use security headerss
Header set X-Content-Type-Options "nosniff"
Header set X-XSS-Protection "1; mode=block"
Header set X-Frame-Options "DENY"
Header set Content-Security-Policy "default-src 'self'"
```

### 2. Run Apache as different account
```
$ useradd apache
$ nano /etc/apache2/apache2.conf
+ User apache
+ Group apache
```

### 3. Set Proper File Permissions
```
$ chmod -R 755 /var/www/html
$ chown -R apache:apache /var/www/html
```

### 4. Install modsecurity
```
$ sudo apt install mod_security
$ service httpd restart
```

### 5. Enable HTTPS
```
$ sudo apt install certbot python3-certbot-apache
$ sudo certbot --apache
```

### 6. Firewall stuff
```
$ sudo ufw allow 'Apache Full'
$ sudo ufw enable
```

### 7. Disable Unused Modules
```
$ sudo a2dismod status
$ sudo a2dismod autoindex
```