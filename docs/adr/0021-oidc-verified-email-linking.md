# 0021. OIDC sign-in links an existing account by verified email

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Michael (owner)
- **Topics:** security, authentication, identity
- **Supersedes:** decision 4 of [0019](0019-management-authentication.md), in part

## Context

ADR 0019 keys identities by issuer and subject and never links them to an
existing account by email. An administrator links an identity by copying the
provider's subject from a denied sign-in in the audit log. In use, that step was
undiscoverable: an operator with an existing account was simply refused, and no
operator should need to know a provider subject.

Linking by any matching email is unsafe. Some providers let users choose or edit
their email, and Microsoft Entra ID neither verifies nor fixes the `email` claim,
so an identity could claim an administrator's address and take the account over.

## Decision

1. On the first sign-in of an unknown issuer and subject, if an account's email
   matches the token's `email` claim (case-insensitive), link the identity to that
   account only when the provider marks the email verified: `email_verified` is
   true, or Entra's optional `xms_edov` claim is true.
2. A matching but unverified email is refused with reason `email_unverified`. The
   email must also satisfy **Allowed email domains** when set. An account that
   already has an identity from this provider is never linked to another one.
3. Linking runs after role mapping and in the same transaction as the sign-in. A
   refused sign-in, including one by an inactive account, links nothing. Each
   link is audited as `oidc_identity_link` with method `verified_email`.
4. After linking, the identity is keyed by issuer and subject as before, so a
   later change of email at the provider does not move it.
5. Explicit linking by an administrator remains for providers that cannot assert
   a verified email.

## Rejected alternatives

- Linking by any matching email allows an account takeover through an editable or
  unverified email claim.
- Keeping explicit linking only leaves existing accounts unable to use SSO without
  a manual step that needs provider internals.
- An administrator setting to turn linking off adds a choice with no safe reason to
  pick it once verification is required.

## Consequences

Existing accounts can use SSO without administrator action when the provider
verifies email. Entra ID needs the `xms_edov` optional claim. Trust moves to the
provider's verification: a provider that marks emails verified without checking
them can link an account. Role mappings and provider MFA still apply.
