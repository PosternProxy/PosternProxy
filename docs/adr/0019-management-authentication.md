# 0019. Management sign-in retains local recovery and maps OIDC identities explicitly

- **Status:** Accepted; decision 4 superseded in part by
  [0021](0021-oidc-verified-email-linking.md) (linking by verified email)
- **Date:** 2026-12-12
- **Deciders:** Michael (owner)
- **Topics:** security, authentication, identity, persistence
- **Extends:** [0003](0003-sqlite-forward-migrations.md), [0014](0014-enforced-import-boundaries.md)

## Context

Management sign-in currently issues a session after password verification.
Operators need a second factor and OIDC sign-in without losing local recovery
access during an identity-provider outage. External identities must not acquire
privileges from email matching or unconfigured claim values.

The [management MFA/OIDC spec](../specs/management-mfa-oidc.md) defines the
acceptance criteria and six delivery increments. Michael accepted this decision
and its four default owner choices in this chat on 2026-12-12.

## Decision

1. Use `github.com/pquerna/otp` for local TOTP. Encrypt enrolled secrets with
   the existing AES-256-GCM helpers; reject reused time steps atomically.
   Store only hashes of single-use recovery codes. Password verification for
   an enrolled account creates a bounded challenge, not a session.
2. Support one OIDC provider in v1, using `github.com/coreos/go-oidc/v3` for
   discovery and ID-token verification and `golang.org/x/oauth2` for code
   exchange with PKCE. Bind each flow with state and nonce. Use the npm
   `qrcode` package to render enrollment QR codes in the browser.
3. Derive roles only from explicit administrator-managed claim mappings.
   No matching mapping means no access. Enable automatic provisioning by
   default, subject to those mappings and configured email-domain restrictions.
4. Key identities by `(issuer, subject)`. Never link by email automatically.
   Administrators may link an identity explicitly. On OIDC sign-in, synchronize
   the mapped role for both OIDC users and linked local users, auditing changes
   and updating the role only when it differs.
5. Retain local password sign-in independently of OIDC availability. Local
   TOTP applies to password sign-in; the identity provider owns OIDC MFA policy.
   Recovery includes single-use codes, audited admin reset of another user,
   and an audited local CLI reset.
6. Preserve session revocation, CSRF, rate limits, route authentication classes,
   package boundaries and the outbound-only agent model. Add forward-only
   migration 014. Ship MFA and OIDC fully in the AGPL edition without feature
   gates; the existing dual-license terms remain in force.

## Rejected alternatives

- SAML adds a second federation protocol outside the v1 scope.
- WebAuthn-only excludes the specified authenticator-app workflow.
- Automatic email linking allows an external identity to take over a local account.
- Taking roles directly from claims bypasses administrator-defined mappings.
- Disabling local login removes recovery during provider outages.

## Consequences

Authentication gains encrypted secrets, replay-sensitive database transactions,
external-provider verification and recovery operations. Tests must exercise
challenge exhaustion, concurrent reuse, account and session revocation, token
validation failures, mapping refusal, email collisions and provider outages.
An in-process fake provider keeps federation tests independent of live services.

Operators must enforce MFA at their identity provider, retain local recovery
credentials and preserve the JWT secret used to derive encryption keys.
Multiple providers, forced enrollment, WebAuthn and federated logout remain
outside v1.

## Evidence

Delivery and verification results are recorded in
[the evidence record](../evidence/0019-management-authentication.md).

2026-12-12: Accepted by the owner. Implemented against the accepted spec and
committed on the feature branch. The full gate (`go run ./scripts/check`) and
the full Playwright suite (43 tests) pass. Validation review added a guard so
OIDC role sync cannot demote the last active admin. No deployment or
live-provider tenant validation is claimed.
