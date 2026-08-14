# Securing Docker

## 1. Limit Container Privileges

Run containers with the least privileges necessary using the `--cap-drop` option.

## 2. Use Read-Only Filesystems

When possible, mount file systems as read-only.

```bash

$ docker run --read-only ...

```

## 3. Regularly Update Images

Keep Docker images up to date with security patches.
