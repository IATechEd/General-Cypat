# Securing SSH

## 1. Disable Root Login

Prevent direct root access.

```bash

$ sudo nano /etc/ssh/sshd_config

```

```plaintext

PermitRootLogin no

```

## 2. Change Default SSH Port

Change the default SSH port from 22 to something less common.

```plaintext

Port 2222

```

## 3. Use Key-Based Authentication

Disable password authentication and use SSH keys instead.

```plaintext

PasswordAuthentication no

```

## 4. Harden the Cipher Suite

```plaintext

KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
MaxAuthTries 4
X11Forwarding no
AllowAgentForwarding no
PermitEmptyPasswords no
Protocol 2

```

## 5. Limit Who Can Log In

```plaintext

AllowUsers alice bob

```

Restrict to the accounts that actually need shell access.
