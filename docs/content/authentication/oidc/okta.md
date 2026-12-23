---
title: Okta
weight: 2
---

# Okta

## 1. Configure Okta

1. Open **Applications → Create App Integration**, choose **OIDC - OpenID Connect**
   and **Web Application**, and register
   `https://proxy.example.com/api/auth/oidc/callback` as the sign-in redirect URI
   (matching your `POSTERNPROXY_CONTROLLER_URL`).
2. Copy the **Client ID** and **Client secret**. Assign the intended users or
   groups on the application's **Assignments** tab.
3. Choose one authorization server and use its exact issuer:
   - **Org authorization server:** `https://<your-okta-domain>`
   - **Custom authorization server (if available in your subscription):**
     `https://<your-okta-domain>/oauth2/default`
4. Add a `groups` claim to the **ID token**:
   - **Org server:** configure the `groups` claim on the application's **Sign On** tab.
   - **Custom server:** open **Security → API → Authorization Servers → Claims**
     and add `groups` to the **ID token** (filtered to groups authorized for this
     application). Claims must come from the same authorization server used as the
     issuer.
5. Enforce MFA through Okta's sign-on policy.

## 2. Configure PosternProxy (**Settings → Single sign-on**)

Enter these values in PosternProxy:

| Field | Value |
|---|---|
| **Issuer URL** | `https://<your-okta-domain>` (org) or `https://<your-okta-domain>/oauth2/default` (custom) |
| **Client ID** | Okta application Client ID |
| **Client secret** | Okta application Client secret |
| **Scopes** | `openid profile email` (add `groups` if your server's claim policy requires it) |
| **Email claim** | `email` |
| **Role claim** | `groups` |
| **Allowed email domains** | Optional comma-separated list (e.g. `example.com`) |

### Role mappings

Add explicit mappings under **Role mappings** (any unmapped user is denied access):

| Claim value | PosternProxy role | Notes |
|---|---|---|
| `posternproxy-admins` | **Admin** | Exact Okta group name emitted in the `groups` claim |
| `posternproxy-viewers` | **Viewer** | Exact Okta group name emitted in the `groups` claim |

> [!NOTE]
> Role mappings match the exact group names emitted in the `groups` ID token claim. If a user belongs to multiple mapped groups, **Admin** takes precedence.

## 3. Test and enable

1. Click **Save** first (so discovery tests the saved settings).
2. Click **Test saved connection** to verify OIDC discovery succeeds.
3. Toggle **Enable OIDC** on and click **Save**.
4. Sign in from a separate browser/incognito session with both a mapped account and an unmapped account to verify access and refusal behavior.

Follow the [generic setup]({{< relref "/authentication/oidc" >}}) for recovery
and identity linking.

Console steps checked against Okta's [groups-claim guide](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/)
and [authorization-server reference](https://developer.okta.com/docs/concepts/auth-servers/)
on 2026-12-12.
