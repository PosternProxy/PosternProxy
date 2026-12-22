---
title: Authentication
weight: 45
bookCollapseSection: true
---

# Management authentication

Local accounts sign in with a password and can enroll an authenticator app
under **Profile menu → Account security**. Administrators should enroll MFA
and keep their recovery codes offline. Local login always remains available,
including when the identity provider cannot be reached.

Administrators can configure one OIDC provider under **Settings → Single
sign-on**. External identities receive access only through explicit role
mappings. OIDC MFA is controlled by your provider's sign-in policy; PosternProxy
does not enforce an `amr` or `acr` claim.

- [Authenticator enrollment and recovery]({{< relref "/authentication/mfa" >}})
- [OIDC setup and provider guides]({{< relref "/authentication/oidc" >}})

Access tokens stay in browser memory. Refresh sessions rotate their tokens and
expire after seven days. MFA reset or disable revokes existing sessions; changes
to passwords, roles or active status also revoke sessions and API tokens.

API tokens remain programmatic credentials with their existing scopes. Their
creation requires a signed-in session, but using an existing token does not
prompt for MFA. Account MFA operations require an interactive session and CSRF
protection, so an API token cannot enroll or disable an authenticator.

MFA and OIDC are included in the AGPL edition. The existing dual-license terms
apply; these features have no license tier or feature gate.
