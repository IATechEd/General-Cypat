# Securing SMTP

## 1. Use TLS

Configure your SMTP server to use TLS for secure email transmission.

```bash

$ sudo nano /etc/postfix/main.cf

```

```plaintext

smtpd_tls_cert_file=/etc/ssl/certs/your_cert.pem
smtpd_tls_key_file=/etc/ssl/private/your_key.pem
smtpd_use_tls=yes

```
