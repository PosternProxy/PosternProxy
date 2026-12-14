---
title: Auth0
weight: 3
---

# Auth0

1. Open **Applications → Create Application**, select **Regular Web
   Application**, and set **Allowed Callback URLs** to
   `https://proxy.example.com/api/auth/oidc/callback`.
2. Copy the client ID and client secret into PosternProxy. Use the exact issuer
   `https://<tenant>.<region>.auth0.com/`, or the configured custom domain.
   Preserve the trailing slash advertised by discovery.
3. Create the intended Auth0 roles and assign them to users. Auth0 does not
   include application roles in the ID token by default. Create and deploy a
   **post-login Action**, then attach it to the Login flow:

```javascript
exports.onExecutePostLogin = async (event, api) => {
  api.idToken.setCustomClaim(
    'https://posternproxy.example.com/roles',
    event.authorization?.roles ?? []
  );
};
```

4. Set PosternProxy's role claim to `https://posternproxy.example.com/roles`.
   The namespace is a claim identifier; it need not host a web page. Add
   explicit mappings from assigned role values to Viewer or Admin. No mapping
   means no access.
5. Request `openid profile email`, select the email claim and configure
   provisioning restrictions. Require MFA through Auth0 policy.
6. Save and test discovery, enable OIDC and verify allowed and unmapped users.

See the [generic setup]({{< relref "/authentication/oidc" >}}) for recovery
and account linking.

Console and Action steps checked against Auth0's [callback guidance](https://support.auth0.com/center/s/article/How-To-Redirect-Users-After-Login)
and [roles-in-ID-token guidance](https://support.auth0.com/center/s/article/add-roles-and-permissions-to-the-id-token-using-actions)
on 2026-12-12.
