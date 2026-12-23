---
title: Auth0
weight: 3
---

# Auth0

## 1. Configure Auth0

1. Open **Applications → Create Application**, select **Regular Web
   Application**, and set **Allowed Callback URLs** to
   `https://proxy.example.com/api/auth/oidc/callback`
   (matching your `POSTERNPROXY_CONTROLLER_URL`).
2. Copy the **Client ID**, **Client Secret**, and your tenant **Domain**.
3. Create the intended roles under **User Management → Roles** (for example
   `PosternProxy.Admin` and `PosternProxy.Viewer`) and assign them to users.
4. Auth0 does not include application roles in the ID token by default. Create and
   deploy a **post-login Action** under **Actions → Flows → Login**:

```javascript
exports.onExecutePostLogin = async (event, api) => {
  api.idToken.setCustomClaim(
    'https://posternproxy.example.com/roles',
    event.authorization?.roles ?? []
  );
};
```

   *(The namespace `https://posternproxy.example.com/roles` is a claim identifier;
   it does not need to resolve to a real web page.)*
5. Require MFA through Auth0's **Security → Multi-factor Auth** policy.

## 2. Configure PosternProxy (**Settings → Single sign-on**)

Enter these values in PosternProxy:

| Field | Value |
|---|---|
| **Issuer URL** | `https://<tenant>.<region>.auth0.com/` (or custom domain — **keep the trailing slash** advertised by discovery) |
| **Client ID** | Auth0 application Client ID |
| **Client secret** | Auth0 application Client Secret |
| **Scopes** | `openid profile email` |
| **Email claim** | `email` |
| **Role claim** | `https://posternproxy.example.com/roles` |
| **Allowed email domains** | Optional comma-separated list (e.g. `example.com`) |

### Role mappings

Add explicit mappings under **Role mappings** (any unmapped user is denied access):

| Claim value | PosternProxy role | Notes |
|---|---|---|
| `PosternProxy.Admin` | **Admin** | Exact Auth0 role name emitted by your post-login Action |
| `PosternProxy.Viewer` | **Viewer** | Exact Auth0 role name emitted by your post-login Action |

> [!NOTE]
> Role mappings match the exact role names emitted in `https://posternproxy.example.com/roles`. If a user holds multiple mapped roles, **Admin** takes precedence.

## 3. Test and enable

1. Click **Save** first (so discovery tests the saved settings).
2. Click **Test saved connection** to verify OIDC discovery succeeds.
3. Toggle **Enable OIDC** on and click **Save**.
4. Sign in from a separate browser/incognito session with both a mapped account and an unmapped account to verify access and refusal behavior.

See the [generic setup]({{< relref "/authentication/oidc" >}}) for recovery
and account linking.

Console and Action steps checked against Auth0's [callback guidance](https://support.auth0.com/center/s/article/How-To-Redirect-Users-After-Login)
and [roles-in-ID-token guidance](https://support.auth0.com/center/s/article/add-roles-and-permissions-to-the-id-token-using-actions)
on 2026-12-12.
