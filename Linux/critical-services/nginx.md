# Securing Nginx

## 1. Disable Server Tokens

Prevent Nginx from revealing its version number.

```bash

$ sudo nano /etc/nginx/nginx.conf

```

```nginx

server_tokens off;

```

## 2. Use Security Headers

Add security headers to your Nginx configuration.

```nginx

add_header X-Content-Type-Options nosniff;
add_header X-XSS-Protection "1; mode=block";
add_header X-Frame-Options DENY;
add_header Content-Security-Policy "default-src 'self'";

```

## 3. Limit Request Methods

Restrict HTTP methods to only what is necessary.

```nginx

if ($request_method !~ ^(GET|POST)$) {
    return 444;
}

```

## 4. Rate Limiting

Implement rate limiting to prevent abuse.

```nginx

http {
    limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;
}
server {
    location / {
        limit_req zone=one burst=5;
    }
}

```
