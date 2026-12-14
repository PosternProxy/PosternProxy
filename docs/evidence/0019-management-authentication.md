# Evidence for ADR 0019: Management authentication

## 2026-12-12: Proposal preparation

- Decision: [ADR 0019](../adr/0019-management-authentication.md), Proposed.
- Contract: [management MFA/OIDC spec](../specs/management-mfa-oidc.md).
- Reviewed current password login and session issuance in
  `internal/api/handlers/auth.go` and `internal/services/session.go`, the user
  model, package-boundary rules, and ADRs 0003, 0005, 0007 and 0014.
- Prepared the ADR with the spec's four default owner choices. Owner acceptance
  remains pending; no dependent implementation has begun.
- No authentication behavior changed. No feature tests, security checks or
  deployment checks have run. The spec's six increments remain unimplemented.

## 2026-12-12: Implementation and verification

- Michael accepted ADR 0019 and its four default owner choices in this chat.
  All six spec increments are implemented in the uncommitted working tree on
  `spec/management-mfa-oidc`, based on revision `9498e37`.
- Foundations: forward migration 014, user model fields, encrypted TOTP secrets,
  hashed recovery codes, and RFC-vector/window/replay tests in
  `internal/security/management_mfa_test.go`. Independent tests first failed
  solely on intended missing interfaces, then passed. The independent author
  corrected one inconsistent epoch boundary expectation.
- MFA: services, HTTP/account routes, login challenges, session method metadata,
  admin reset, and CLI reset. Independent service and HTTP tests in
  `internal/services/management_mfa_test.go` and
  `internal/api/management_auth_test.go` cover replay, exhaustion, expiry,
  credential changes, concurrent consumption, recovery, CSRF and token refusal.
  `cmd/posternproxy/reset_mfa_test.go` verifies clearing and CLI audit attribution.
- OIDC: encrypted provider configuration, code flow with PKCE/state/nonce,
  identity resolution and explicit role mapping. The in-process RSA-signing
  fake provider in `internal/services/management_oidc_test.go` exercises roles,
  invalid tokens and signatures, expired flows, email collisions, inactive
  users, linked local roles, provisioning restrictions and provider outages.
  These backend tests passed on their first implementation run; no red result
  is claimed for them.
- Fresh review identified session issuance after concurrent identity unlink,
  and account MFA requests failing to refresh expired access authorization.
  Both were fixed and independently rechecked. The deterministic tests in
  `internal/services/management_auth_race_test.go` also prevent stale MFA proof
  surviving reset/re-enrollment. Runtime redirect and trusted client-IP audit
  regression tests are in `internal/services/oidc_runtime_test.go`.
- Windows verification: `go run ./scripts/check` passed, including Go checks
  for Linux and Windows, tests, gosec, govulncheck, gitleaks, frontend type-check,
  lint/build and npm audit. Govulncheck reported no reachable vulnerabilities;
  its unused imported/module advisories remain informational. Npm audit found
  zero vulnerabilities. Existing Vite devtools peer warnings remain unchanged.
- `npx playwright test e2e/management-auth.spec.ts e2e/auth.spec.ts
  --project=chromium` passed all eight tests. They exercise password login,
  refresh/logout, MFA enrollment/QR/recovery, TOTP and recovery login, code reuse
  refusal, saved SSO configuration/redaction, public SSO button, and expired
  authorization refresh without retrying rejected MFA credentials. Chromium
  was unavailable in the sandbox on the first attempt; the installed browser
  run outside that restriction passed without test retries.
- The independent reviewer ran `go test ./internal/services ./internal/api
  ./cmd/posternproxy -run 'Management|ResetMFA' -count=1`: all packages passed,
  with no remaining concrete security blockers reported.
- Documentation covers Entra ID, Auth0, Okta and generic providers, operational
  recovery and root-secret coupling. Vendor console steps were checked against
  linked current documentation on 2026-12-12. Dual licensing and the outbound
  agent model remain unchanged; the authentication features have no tier gate.
- Limits: no deployment, live-provider tenants, federated logout, forced
  enrollment or provider MFA claim enforcement is claimed. The browser SSO
  button test intercepts only public configuration; protocol verification uses
  the local fake provider. Human review and opening the PR remain with the owner.

- Final claim-shape review reproduced a Go JSON decoding edge case: an array
  containing a mapped string and `null` could be accepted as a string slice.
  `TestOIDCRoleClaimRejectsMixedArrays` failed before the fix. Role parsing now
  requires every array element to be a string and denies the whole malformed
  claim. The OIDC regression suite passes with the strict parser.

- Final full gate after strict claim validation: `go run ./scripts/check` passed
  in 1m33s. The gate reported 375 test entries: 370 passed, zero failed and
  five skipped entries for packages with no tests. No required check was skipped.

## 2026-12-12: Validation review and commit

- A validation review of the implementation against the spec's acceptance
  criteria found one defect: OIDC role sync could demote the only active admin
  (including a linked local admin), and no supported path restored the role.
  Role sync now refuses that sign-in with reason `last_admin` and keeps the
  stored role. `TestManagementOIDCRoleSyncKeepsLastAdmin` covers the only-admin,
  inactive-other-admin and active-other-admin cases. Two existing tests that
  demoted the sole admin were given a second admin in their setup.
- Docs (OIDC overview and troubleshooting), spec and changelog describe the
  guard.
- `go run ./scripts/check -go` passed after the fix. The work was committed on
  `spec/management-mfa-oidc` as `4233e03`.
- The full Playwright suite (`npx playwright test`, both projects) passed: 43
  tests, zero failures, no retries. This includes the four
  `management-auth.spec.ts` tests and the existing auth, CSRF and HTTPS
  session tests.
- Still not claimed: deployment, sign-in against live Entra ID, Okta or Auth0
  tenants, federated logout, forced enrollment, or provider MFA claim
  enforcement.
