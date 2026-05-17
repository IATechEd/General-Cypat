# Securing PHP

### 1. Restrict PHP Information Leakage
Edit the PHP configuration file to prevent exposure of PHP version information.
```bash
$ sudo nano /etc/php5/apache2/php.ini
```
```ini
expose_php = Off
```

### 2. Disable Remote Code Execution
Prevent remote file access and code execution.
```bash
$ sudo nano /etc/php5/apache2/php.ini
```
```ini
allow_url_fopen = Off
allow_url_include = Off
```

### 3. Disable Dangerous PHP Functions
Disable functions that can be exploited for remote code execution.
```bash
$ sudo nano /etc/php5/apache2/php.ini
```
```ini
disable_functions = exec,shell_exec,passthru,system,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source,proc_open,pcntl_exec
```

### 4. Enable Limits in PHP
Set limits to mitigate resource exhaustion attacks.
```bash
$ sudo nano /etc/php5/apache2/php.ini
```
```ini
upload_max_filesize = 2M
max_execution_time = 30
max_input_time = 60
```

### 5. Disable Display Errors
Prevent PHP from displaying errors in production environments, which can reveal sensitive information.
```bash
$ sudo nano /etc/php5/apache2/php.ini
```
```ini
display_errors = Off
log_errors = On
error_log = /var/log/php_errors.log
```

### 6. Set Secure Session Configuration
Enhance session security by configuring session settings.
```bash
$ sudo nano /etc/php5/apache2/php.ini
```
```ini
session.cookie_httponly = 1
session.cookie_secure = 1  ; Ensure this is set to 1 if using HTTPS
```

### 7. Use PHP-FPM (if applicable)
Consider using PHP-FPM for improved performance and security, especially for handling heavy loads.

### 8. Regular Updates
Keep PHP and its extensions up to date to mitigate vulnerabilities.
```bash
$ sudo apt update
$ sudo apt upgrade
```

### 9. Use a Web Application Firewall (WAF)
Implement a WAF to protect against common web vulnerabilities.

### 10. Monitor Logs
Regularly monitor PHP error logs for suspicious activity.
```bash
$ tail -f /var/log/php_errors.log
```