---
title: Authenticator MFA and recovery
weight: 1
---

# Authenticator MFA and recovery

## Enroll

1. Sign in with a local account. Open the profile menu and **Account security**.
2. Enter the current password and choose **Enroll authenticator**.
3. Scan the QR code with a TOTP authenticator, or enter the displayed secret
   manually. PosternProxy uses six digits with a 30-second period.
4. Enter a code and choose **Confirm enrollment**. Enrollment is enabled only
   after this confirmation succeeds.
5. Copy or download the ten recovery codes and store them securely. They appear
   once. Each code can be used for one sign-in.

OIDC accounts manage MFA at their identity provider instead.

## Sign in

Enter your local email and password, then the authenticator code. Password
verification alone does not create a session for an enrolled account. The
challenge expires after five minutes and is deleted after five failed attempts.
Choose **Start again** if it expires.

Codes in the current time step and the adjacent steps are accepted, but an
accepted step cannot be reused. Use a fresh code for each sign-in or account
operation and keep the controller and authenticator clocks synchronized.

## Recovery and changes

Choose **Use a recovery code** on the second sign-in step if the authenticator
is unavailable. After signing in, contact another administrator to reset MFA
if you cannot supply a current authenticator code for account changes.

**Regenerate recovery codes** requires the current password and a fresh
authenticator code. All previous recovery codes become invalid. **Disable
MFA** requires the same credentials, removes secrets and codes, and signs out
existing sessions.

Another administrator can select **Users → Edit → Authentication → Reset
MFA** and confirm. Administrators cannot use this action on themselves.
Reset clears enrollment and recovery codes and revokes sessions. Verify the
requester's identity before resetting their MFA.

An operator with shell access can recover without extracting any production
secret. Run the command as the `posternproxy` user with the controller
configuration loaded so it opens the live database:

```bash
sudo -u posternproxy bash -c 'set -a; . /etc/posternproxy/config.env; set +a; /usr/local/bin/posternproxy reset-mfa --email operator@example.com'
```

The command writes an audit record with actor `cli` and prints no secrets.
Enroll a new authenticator after the reset.

## Protect the controller secret

TOTP secrets are encrypted using the key derived from the JWT secret, as are
stored SSH credentials. Changing or losing the JWT secret makes enrolled TOTP
secrets unreadable. Restore the original secret or reset affected users' MFA
and enroll again. Keep the stable controller secret with protected backups.
