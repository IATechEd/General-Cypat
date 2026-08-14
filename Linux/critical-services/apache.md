# Securing Apache

## 1. Server config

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
    Require all denied
</LimitExcept>

# Use security headers

Header set X-Content-Type-Options "nosniff"
Header set X-XSS-Protection "1; mode=block"
Header set X-Frame-Options "DENY"
Header set Content-Security-Policy "default-src 'self'"

```

## 2. Run Apache as a dedicated account

```

$ useradd apache
$ nano /etc/apache2/apache2.conf
+ User apache
+ Group apache

```

## 3. Set Proper File Permissions

```

$ chmod -R 755 /var/www/html
$ chown -R apache:apache /var/www/html

```

## 4. Install ModSecurity

On Debian/Ubuntu the module package is `libapache2-mod-security2` plus the Core Rule Set:

```

$ sudo apt install libapache2-mod-security2 modsecurity-crs
$ sudo a2enmod security2 headers
$ sudo systemctl restart apache2

```

Validate the config before restarting: `apache2ctl -t`.

## 5. Enable HTTPS

```

$ sudo apt install certbot python3-certbot-apache
$ sudo certbot --apache

```

## 6. Firewall

```

$ sudo ufw allow 'Apache Full'
$ sudo ufw enable

```

## 7. Disable Unused Modules

```

$ sudo a2dismod status
$ sudo a2dismod autoindex
$ sudo systemctl reload apache2

```
