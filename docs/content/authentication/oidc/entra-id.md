---
title: Microsoft Entra ID
weight: 1
---

# Microsoft Entra ID

## 1. Configure Microsoft Entra ID

1. In the Entra admin center, open **App registrations → New registration**.
   Register the management application for your tenant. Under **Authentication**,
   add a **Web** platform with
   `https://proxy.example.com/api/auth/oidc/callback` as the redirect URI
   (matching your `POSTERNPROXY_CONTROLLER_URL`).
2. Under **Certificates & secrets**, create a client secret and copy its **Value**
   (not the Secret ID). Record the expiry date and rotate it in PosternProxy
   before it expires.
3. **Define roles (recommended: App roles):**
   - Under **App roles → Create app role**, create roles with **Allowed member types**
     set to **Users/Groups**, for example:
     - Display name `PosternProxy Admin`, Value `PosternProxy.Admin`
     - Display name `PosternProxy Viewer`, Value `PosternProxy.Viewer`
   - Open **Enterprise applications → `<your app>` → Users and groups** and assign
     users or groups to those roles.
   - *Alternative (Groups):* Under **Token configuration → Add groups claim**, emit
     security groups and note each group's Object ID (UUID). If a user's group
     count exceeds Entra's JWT limit, Entra emits an overage claim instead of the
     list and PosternProxy denies access; App roles avoid this limit.
4. Under **Token configuration → Add optional claim → ID**, add `email` and
   `xms_edov`. `xms_edov` tells PosternProxy that the email's domain is verified
   by its owner, allowing a first SSO sign-in to link automatically to an existing
   PosternProxy account with the same email. Without it, an existing user is
   refused with `email_unverified`.
5. Require MFA through Entra's Conditional Access or sign-in policy.

## 2. Configure PosternProxy (**Settings → Single sign-on**)

Enter these values in PosternProxy:

| Field | Value |
|---|---|
| **Issuer URL** | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| **Client ID** | Application (client) ID from Entra Overview |
| **Client secret** | Client secret **Value** from step 2 |
| **Scopes** | `openid profile email` |
| **Email claim** | `email` (or `preferred_username` if your directory has no `email` attribute) |
| **Role claim** | `roles` (for App roles) or `groups` (for security groups) |
| **Allowed email domains** | Optional comma-separated list (e.g. `example.com`) |

### Role mappings

Add explicit mappings under **Role mappings** (any unmapped user is denied access):

| Claim value | PosternProxy role | Notes |
|---|---|---|
| `PosternProxy.Admin` | **Admin** | Matches the App role **Value** (or group Object ID if using `groups`) |
| `PosternProxy.Viewer` | **Viewer** | Matches the App role **Value** (or group Object ID if using `groups`) |

> [!NOTE]
> Role mappings match the exact **Value** string from Entra's App role (or the group **Object ID** UUID when using `groups`), not the display name. If a user holds multiple mapped values, **Admin** takes precedence.

## 3. Test and enable

1. Click **Save** first (so discovery tests the saved settings).
2. Click **Test saved connection** to verify OIDC discovery succeeds.
3. Toggle **Enable OIDC** on and click **Save**.
4. Sign in from a separate browser/incognito session with both a mapped account and an unmapped account to verify access and refusal behavior.

Follow the [generic setup]({{< relref "/authentication/oidc" >}}) for linking,
recovery and refusal behavior.

Console steps checked against Microsoft's [registration guide](https://learn.microsoft.com/en-us/graph/auth-register-app-v2),
[app-role guidance](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-web-app-role-based-access-control)
and [claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
on 2026-12-12.
