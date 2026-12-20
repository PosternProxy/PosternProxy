---
title: OIDC single sign-on
weight: 2
---

# OIDC single sign-on

PosternProxy supports one OIDC provider with authorization code flow and PKCE.
Keycloak, Authentik and other standards-compliant providers can use these
generic steps. See also the guides for [Microsoft Entra ID]({{< relref
"/authentication/oidc/entra-id" >}}), [Okta]({{< relref
"/authentication/oidc/okta" >}}) and [Auth0]({{< relref
"/authentication/oidc/auth0" >}}).

## Configure

1. Set `POSTERNPROXY_CONTROLLER_URL` to the public HTTPS management URL and
   restart. For example, `https://proxy.example.com`. Without a valid controller
   URL, enabling OIDC is refused.
2. Register a confidential web application at the provider. Use the exact
   redirect URI shown in Settings, for example
   `https://proxy.example.com/api/auth/oidc/callback`.
3. In **Settings → Single sign-on**, enter the issuer URL exactly as advertised
   by discovery, client ID and client secret. An empty secret field preserves
   the stored secret; the saved secret is never returned.
4. Request `openid profile email`, plus provider-specific scopes where needed.
   Choose the email claim and the role claim. Role values must be a string or
   an array of strings in the ID token. Namespaced claim names are supported.
5. Add explicit claim-value mappings to **Viewer** or **Admin**. For example,
   `PosternProxy.Viewer → Viewer`. No matching mapping means no access. If
   several values match, an Admin mapping takes precedence. A claim value
   literally named `admin` grants nothing unless an administrator maps it.
6. Optionally restrict auto-provisioned accounts to comma-separated email
   domains. Automatic account creation defaults to enabled, but still requires
   a role mapping. Disable it to require explicit identity linking first.
7. Save, then **Test saved connection** to check discovery. It tests the saved
   settings, not unsaved edits, and says why discovery failed: no saved issuer, an
   issuer mismatch, DNS, a timeout, a certificate or an HTTP error. This does not test
   credentials or issue a session. Enable OIDC and save when ready.
8. Require MFA in the provider's sign-in policy and test with a separate browser
   session while retaining a local recovery account.

## Identity linking and roles

The first SSO sign-in of a person who already has a PosternProxy account links
to that account when the emails match and the provider says the email is
verified: the ID token carries `email_verified: true`, or, for Microsoft Entra ID,
`xms_edov: true`. Case is ignored. The email must also be in **Allowed email
domains** when set. The link is audited as `oidc_identity_link`. After that the
identity is keyed by issuer and subject (`sub`), so a later email change at the
provider does not affect it. Without a matching account, a new one is created
when automatic provisioning is on.

A matching email that is not verified is refused with `email_unverified`, because
some providers let users set their own email. An account already linked to a
different identity from the same provider is refused with `email_in_use`.

**Link SSO identity** under **Users → Edit → Authentication** is only for
providers that cannot mark email as verified. Copy the issuer and subject from
the refused sign-in's `oidc_login_denied` audit entry. Unlinking revokes SSO
sessions; an OIDC-only account must retain at least one identity.

A linked local account may sign in with either method. Every OIDC sign-in
synchronizes its role from the configured mappings, including for local
accounts, and audits changes. A role change revokes existing credentials.
A sign-in that would remove the last active administrator is refused and the
stored role is kept: the audit log records `oidc_login_denied` with reason
`last_admin`. Make another account an administrator first, or restore the
provider group or role. Keeping one local administrator account avoids
depending on the provider for administration.
An inactive account cannot sign in through either method.

## Availability and troubleshooting

Discovery is cached for one hour; failed discovery is not cached. Provider
failure affects SSO only. Local password and authenticator sign-in remain
available. PosternProxy logout ends its own session; it does not sign out of
the provider. Provider-initiated login and federated logout are outside v1.

| Symptom | Check |
|---|---|
| Redirect URI mismatch | Register the exact Settings redirect URI, including scheme, host and path. |
| `invalid_response` | Retry from the login page; check state-cookie support, token audience, nonce, issuer and controller clock. |
| Issuer mismatch | Use the exact discovery issuer; a trailing slash can matter, especially for Auth0. |
| `denied` | Check account activity, role claim and mappings, provisioning policy and email domains. |
| Missing role claim | Include it in the ID token; verify provider assignments and group-overage behavior. |
| `last_admin` in audit | The provider no longer maps the only active administrator to Admin. Promote another account first, or restore the mapping. |
| `email_unverified` in audit | The provider did not mark the email as verified. For Entra ID, add the `xms_edov` optional claim. Otherwise link the identity explicitly. |
| `email_in_use` in audit | The account is already linked to another identity from this provider. Unlink it first if it is stale. |
| `provider_unavailable` | Check issuer discovery, DNS, TLS, provider availability and client-secret expiry. |
| `rate limit exceeded` | Wait one minute. Each SSO sign-in uses 2 of 20 requests/min per IP. Behind a proxy, set `POSTERNPROXY_TRUSTED_PROXIES` so users do not share the proxy's IP. |
| Back at the login page with no message | Update to a release that shows SSO errors, then check the audit log for `oidc_login_denied`. |
| Codes or tokens expire unexpectedly | Synchronize the controller and provider clocks. |

Browser errors use short codes only. Check the audit log for denial reasons;
do not paste tokens, authorization codes or secrets into support logs.
