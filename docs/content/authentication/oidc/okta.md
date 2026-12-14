---
title: Okta
weight: 2
---

# Okta

1. Open **Applications → Create App Integration**, choose **OIDC** and **Web
   Application**, and register
   `https://proxy.example.com/api/auth/oidc/callback` as the sign-in redirect URI.
2. Copy the client ID and secret into PosternProxy. Assign the intended users
   or groups on the application's **Assignments** tab.
3. Choose one authorization server and use its exact issuer. The org server
   uses `https://<your-okta-domain>`; a custom server can use
   `https://<your-okta-domain>/oauth2/default`. Custom-server availability
   depends on your Okta subscription and server access policy.
4. For the **org server**, configure the application's groups claim on its
   **Sign On** tab. For a **custom server**, open **Security → API →
   Authorization Servers → Claims** and add `groups` to the **ID token**,
   with a filter limited to groups authorized for this application. Ensure it
   is included in the ID token returned by the code flow.
5. Set PosternProxy's role claim to `groups`. Explicitly map the allowed group
   values to Viewer or Admin. Request `openid profile email`, adding `groups`
   if the selected server's claim policy requires that scope.
6. Enforce MFA through Okta policy. Save and test discovery, enable OIDC, then
   check allowed and unmapped accounts.

Follow the [generic setup]({{< relref "/authentication/oidc" >}}) for recovery
and identity linking. Claims must come from the server used by the issuer;
configuring a different server's groups claim will not grant access.

Console steps checked against Okta's [groups-claim guide](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/)
and [authorization-server reference](https://developer.okta.com/docs/concepts/auth-servers/)
on 2026-12-12.
