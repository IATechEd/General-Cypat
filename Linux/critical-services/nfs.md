# Securing NFS

## 1. Use Secure NFS Versions

Ensure you are using NFSv4 or later, which offers better security features.

## 2. Limit Exports

Restrict access to NFS shares in the `/etc/exports` file.

```bash

/path/to/share client_ip(rw,sync,no_subtree_check)

```
