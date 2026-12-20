---
title: Microsoft Entra ID
weight: 1
---

# Microsoft Entra ID

1. In the Entra admin center, open **App registrations → New registration**.
   Register the management application for your tenant. Under **Authentication**,
   add a **Web** platform with
   `https://proxy.example.com/api/auth/oidc/callback` as the redirect URI.
2. Under **Certificates & secrets**, create a client secret. Save its value
   securely and record the expiry date. Replace it in PosternProxy before it
   expires; an expired secret stops new SSO sign-ins.
3. Set PosternProxy's issuer to
   `https://login.microsoftonline.com/<tenant-id>/v2.0`, with the directory's
   tenant ID, and copy the application's client ID and secret into Settings.
4. Prefer **App roles** such as `PosternProxy.Admin` and `PosternProxy.Viewer`.
   Assign them under **Enterprise applications → Users and groups**. Set
   PosternProxy's role claim to `roles` and explicitly map each role value.
5. Alternatively, under **Token configuration**, add a groups claim and map
   the emitted group object IDs using role claim `groups`. When group membership
   exceeds the JWT group limit, Entra emits overage information instead of the
   groups list. PosternProxy does not fetch that list from Graph, so missing
   mappings deny access. App roles avoid dependence on the full groups list.
6. Under **Token configuration → Add optional claim → ID**, add `email` and
   `xms_edov`. `xms_edov` tells PosternProxy that the email's domain is verified
   by its owner, which lets a first SSO sign-in link to an existing account with
   the same email. Without it, a person who already has an account is refused
   with `email_unverified`; new people are unaffected.
7. Request `openid profile email`. If `email` is absent, add it as an optional
   claim or select `preferred_username` as the email claim when it contains a
   valid email address. The stable identity remains issuer and `sub`.
8. Require MFA through Entra's sign-in policy. Save and test discovery, enable
   OIDC, then verify both an allowed and an unmapped account.

Follow the [generic setup]({{< relref "/authentication/oidc" >}}) for linking,
recovery and refusal behavior.

Console steps checked against Microsoft's [registration guide](https://learn.microsoft.com/en-us/graph/auth-register-app-v2),
[app-role guidance](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-web-app-role-based-access-control)
and [claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
on 2026-12-12.
