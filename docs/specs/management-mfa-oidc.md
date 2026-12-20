# Management MFA and OIDC sign-in

- **Status:** Built in the working tree. Owner accepted ADR 0019 and all four
  default owner choices on 2026-12-12. Verification and limitations are recorded
  in the execution record and ADR evidence. Not deployed.
- **Tracks:** GitHub issue "Management MFA / OIDC" (Next-release security epic).
- **Size/zone:** large, security-sensitive. Changes the management login flow,
  session issuance, the users schema, the route auth registry and the frontend
  auth store. Needs extra review under the "auth" rule in `AGENTS.md`.
- **Scope:** the management UI and API on the controller only. Agents have no
  management login, so controller/edge parity is not affected.
- **Licensing:** no commercial implications. MFA and SSO ship in the AGPL edition
  in full. The commercial license grants usage rights only and must not gate any
  part of this feature. Do not add an "enterprise" flag, tier check or license
  check.

## Implementer brief

Read `AGENTS.md`, `CONTRIBUTING.md` and this spec before writing code. Then:

- Work on a branch off `master`, one increment per commit (or small group of
  commits). Run `go run ./scripts/check` green before you call any increment
  done. Do not open a pull request: prepare the branch and a PR description
  draft, and a person opens it.
- Follow the package boundaries in `internal/architecture/boundaries_test.go`:
  crypto/TOTP primitives in `internal/security`, token/claim types and
  middleware in `internal/auth`, database logic in `internal/services`, HTTP in
  `internal/api/handlers`, wiring in `internal/api/router.go` and
  `internal/app`.
- Every new route goes into `authRegistry()` in `internal/api/route_auth_test.go`
  with the right class. The build fails otherwise.
- Migrations are forward-only and frozen (ADR 0003). Add new files; never edit
  `001`–`013`.
- No secrets in logs or audit details: no TOTP secrets, codes, recovery codes,
  client secrets, ID tokens, access tokens, authorization codes or state values.
- Stop and ask the owner where this spec marks an **Owner decision**, or when
  something in the code contradicts the spec.

## Baseline before implementation

| Area | Where | Notes |
|---|---|---|
| Users | `001_initial.sql` `users`; `internal/models/user.go`; `internal/services/user.go` | Roles `admin` and `viewer` only (CHECK constraint). `password_hash NOT NULL`. |
| Login | `internal/api/handlers/auth.go` `Login` | bcrypt cost 12, constant-time dummy compare for unknown users, `failed_login`/`login` audit. Returns `{access_token, user}` with 201 and sets the `refresh_token` cookie (HttpOnly, SameSite=Strict, Path `/api/auth`). |
| Sessions | `internal/auth/jwt.go`; `internal/services/session.go`; `002_auth_sessions.sql` | HS256 access token (15 min) plus a DB-backed refresh session (7 days, one-time rotation). Trigger `users_revoke_credentials` deletes sessions and revokes API tokens when `password_hash`, `role` or `is_active` is updated. |
| Middleware | `internal/auth/middleware.go` | `Middleware`, `RequireAdmin`, `RequireSession`, `RequireScope`, `RequireManagementScope`. |
| CSRF | `internal/security/csrf.go`; `router.go` | Double-submit cookie. Applied to the protected group. **Everything under `/api/auth/*` is exempt.** |
| Rate limit | `internal/security/ratelimit.go`; `router.go` | Login: 5/min/IP. No per-account lockout. |
| Audit | `internal/services/audit.go` `Log` | Redacts setting keys containing secret/token/key/auth and similar. |
| Encryption | `internal/security/encrypt.go` | AES-256-GCM via `Encrypt`/`Decrypt` with `cfg.EncryptionKey`. |
| Settings | `internal/services/settings.go` | KV table with an allowlist; admin-only `GET/PUT /api/settings/`. |
| CLI recovery | `cmd/posternproxy/reset_password.go` | `posternproxy reset-password [--email]`. |
| API tokens | `internal/services/api_token.go` | Minted only from a session (`RequireSession` on `POST /api/tokens/`). Revoked by the same trigger. |
| Frontend | `frontend/src/views/LoginView.vue`, `stores/auth.ts`, `api/auth.ts`, `api/client.ts`, `router/index.ts`, `views/UsersView.vue`, `views/SettingsView.vue` | Access token in memory; `tryRestore` calls refresh. Change-password UI is in `UsersView.vue`. |
| Docs | `docs/content/users/_index.md`, `docs/content/administration/security-hardening.md` | Hardening page currently suggests 2FA "at the reverse proxy level … see the roadmap". |

The baseline had no OIDC, OAuth2 or TOTP dependencies; implementation adds the approved libraries.

## Goals and acceptance criteria

From the issue, made testable:

1. **MFA enrollment and enforcement.** A local user can enroll TOTP, confirm it
   with a valid code, and from then on password login does not issue a session
   until a valid TOTP or recovery code is supplied.
2. **OIDC mapped to a configured role only.** An OIDC identity gets a role only
   from an explicit mapping an admin configured. With no matching mapping, login
   is refused. No claim value, email address or IdP setting can make a user an
   admin on its own.
3. **Recovery without reading production secrets.** A user who lost their
   authenticator can sign in with a recovery code. An admin can reset another
   user's MFA from the UI. An operator with shell access can reset MFA with a CLI
   command. None of these require reading `secret.key`, the database or any
   other secret.
4. **Local login survives an IdP outage.** Local password (+MFA) login works
   when the OIDC issuer is unreachable or misconfigured.
5. **Guardrails preserved.** Existing roles, CSRF protection, rate limits,
   session revocation triggers and audit logging stay in force.
6. **Provider documentation.** Step-by-step setup guides for Microsoft Entra ID,
   Auth0 and Okta, plus a generic OIDC page.

## Design

### Dependencies

| Module | Use | License |
|---|---|---|
| `github.com/pquerna/otp` | TOTP generation/validation, `otpauth://` URI | Apache-2.0 |
| `github.com/coreos/go-oidc/v3` | Discovery, JWKS, ID token verification | Apache-2.0 |
| `golang.org/x/oauth2` | Authorization code exchange with PKCE | BSD-3-Clause |
| `qrcode` (npm) | Render the enrollment QR code in the browser | MIT |

All are AGPLv3-compatible. Run `govulncheck` and the frontend audit through
`scripts/check` after adding them. If the owner prefers fewer dependencies,
TOTP (RFC 6238) is small enough to implement in `internal/security` with
table-driven tests against the RFC test vectors. **Owner decision:** library or
in-house TOTP. Default to the library.

### Schema (migration `014_management_mfa_oidc.sql`)

```sql
ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'
    CHECK (auth_source IN ('local', 'oidc'));
ALTER TABLE users ADD COLUMN totp_secret_encrypted TEXT;      -- NULL = not enrolled
ALTER TABLE users ADD COLUMN totp_enabled_at TEXT;            -- NULL until confirmed
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;  -- replay guard

CREATE TABLE user_recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,   -- SHA-256 hex of the normalized code
    used_at    TEXT,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX user_recovery_codes_user ON user_recovery_codes(user_id);

CREATE TABLE auth_mfa_challenges (
    id_hash    TEXT    PRIMARY KEY, -- SHA-256 of the challenge token
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT    NOT NULL
);

CREATE TABLE oidc_provider (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),  -- singleton in v1
    enabled                  INTEGER NOT NULL DEFAULT 0,
    display_name             TEXT    NOT NULL DEFAULT 'Single sign-on',
    issuer_url               TEXT    NOT NULL DEFAULT '',
    client_id                TEXT    NOT NULL DEFAULT '',
    client_secret_encrypted  TEXT    NOT NULL DEFAULT '',
    scopes                   TEXT    NOT NULL DEFAULT 'openid profile email',
    role_claim               TEXT    NOT NULL DEFAULT 'groups',
    email_claim              TEXT    NOT NULL DEFAULT 'email',
    allowed_email_domains    TEXT    NOT NULL DEFAULT '',  -- comma-separated; empty = any
    auto_provision           INTEGER NOT NULL DEFAULT 1,
    updated_at               TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE oidc_role_mappings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_value TEXT NOT NULL UNIQUE,
    role        TEXT NOT NULL CHECK (role IN ('admin', 'viewer'))
);

CREATE TABLE user_identities (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer     TEXT    NOT NULL,
    subject    TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (datetime('now')),
    last_login TEXT,
    UNIQUE (issuer, subject)
);

ALTER TABLE auth_sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password';
```

Also add a trigger that deletes a user's `auth_sessions` when
`totp_enabled_at` changes from non-NULL to NULL (MFA disabled or reset), so a
reset logs out existing sessions. Keep it in the new migration; do not touch the
existing triggers.

OIDC users still need a `password_hash` (the column is `NOT NULL`). Store a
fixed marker such as `!oidc` that can never match a bcrypt compare, and reject
password login for `auth_source = 'oidc'` explicitly before comparing (keep the
dummy compare so timing does not reveal the account type).

**Role sync:** only update a user's role when the mapped role differs from the
stored one. The existing credential-revocation trigger runs on role updates,
with a `WHEN` guard that revokes credentials only when authority changes.
A sync that would demote the last active admin is refused: the sign-in is
denied with reason `last_admin` and the stored role is kept, so a provider-side
change cannot leave the installation without an administrator.

### MFA (TOTP)

**Primitives (`internal/security/totp.go`, `recovery.go`):**
- 20-byte random secret, SHA-1, 6 digits, 30 s period (the authenticator-app
  default). Accept the current step ±1.
- Reject a code whose step is `<= totp_last_step`, then store the accepted step,
  in the same transaction, so a code cannot be replayed.
- Recovery codes: 10 codes, 10 characters each from an unambiguous alphabet,
  shown as `xxxxx-xxxxx`. Store SHA-256 of the normalized form (lower-case, no
  dash). The codes are high-entropy, so a fast hash is fine. Compare with
  `subtle.ConstantTimeCompare`.
- The TOTP secret is encrypted with `security.Encrypt(cfg.EncryptionKey, …)`.
  Note in the docs that rotating the JWT secret makes enrolled TOTP secrets
  unreadable, as it already does for SSH credentials; affected users must be
  reset.

**Login flow (two steps):**
1. `POST /api/auth/login` with email and password. If the password is good and
   the user has `totp_enabled_at` set, do **not** issue a session. Return
   `200 {"mfa_required": true, "mfa_token": "<opaque>"}`. The token is 32 random
   bytes; store its SHA-256 in `auth_mfa_challenges` with a 5-minute expiry.
   Users without MFA get today's 201 response unchanged.
2. `POST /api/auth/mfa/verify` with `{mfa_token, code}` or
   `{mfa_token, recovery_code}`. Look up the challenge, increment `attempts`,
   and delete it after 5 failures or on success. On success re-check that the
   user is active, then call `SessionService.Issue` with
   `auth_method = "password+totp"` or `"password+recovery"`, set the refresh
   cookie and return the same body as today's login.
- This route sits under `/api/auth`, so it is CSRF-exempt like login. That is
  acceptable because it carries no ambient credential: the challenge token is in
  the body. Put it behind the login rate limiter.
- Audit: `login` with details `{"method": "totp"}` or `{"method": "recovery_code",
  "remaining": n}`; `failed_mfa` on a bad code. Never log the code.
- Expired challenges are deleted opportunistically on insert; no background job.

**Enrollment and management (`/api/account/mfa/...`, protected group, CSRF on,
`classSession`, so API tokens cannot use them):**

| Route | Body | Effect |
|---|---|---|
| `GET /api/account/mfa` | — | `{enrolled, enabled_at, recovery_codes_remaining}` |
| `POST /api/account/mfa/enroll` | `{current_password}` | Creates a pending secret (stored encrypted, `totp_enabled_at` stays NULL). Returns `{secret, otpauth_uri}`. Replaces any earlier pending secret. Refused if MFA is already enabled. |
| `POST /api/account/mfa/confirm` | `{code}` | Validates against the pending secret; sets `totp_enabled_at`, generates recovery codes, returns them **once**. Audit `mfa_enroll`. |
| `POST /api/account/mfa/recovery-codes` | `{current_password, code}` | Replaces all recovery codes; returns the new set once. Audit `mfa_recovery_regenerate`. |
| `DELETE /api/account/mfa` | `{current_password, code}` | Disables MFA, clears secret and codes. Audit `mfa_disable`. Trigger logs out sessions. |

These routes are for local users. For `auth_source = 'oidc'`, return 409: MFA for
OIDC users belongs to the IdP.

**Admin reset:** `POST /api/users/{id}/mfa/reset` (`classAdmin`). Clears secret,
recovery codes and `totp_enabled_at`. Audit `mfa_reset` with the target user ID
and the actor. An admin cannot reset their own MFA this way; they use the
self-service route, so a stolen admin session cannot silently strip the
admin's own second factor without the current code.

**CLI reset:** `posternproxy reset-mfa --email <address>`, next to
`reset-password` in `cmd/posternproxy`. Clears MFA for that user, prints a
confirmation (no secrets) and writes an audit record with actor `cli`. Shared
logic goes in `internal/services`, not in `cmd/`.

### OIDC sign-in

**Provider model.** One provider in v1 (the `oidc_provider` singleton).
**Owner decision:** single provider for v1 (default) or multiple. The table and
routes are shaped so a later `provider_id` column can be added without breaking
the API.

**Admin configuration API (`classAdmin`, CSRF on):**

| Route | Effect |
|---|---|
| `GET /api/settings/oidc` | Config with `client_secret` replaced by `client_secret_set: bool`, plus mappings and the computed redirect URI. |
| `PUT /api/settings/oidc` | Update config. An empty `client_secret` field keeps the stored one. Validate: `issuer_url` is `https://` (allow `http://localhost` only for tests), `client_id` non-empty when enabled, claim names match `^[A-Za-z0-9_.:/\-]+$`. Audit `oidc_config_change` with secrets redacted. |
| `PUT /api/settings/oidc/mappings` | Replace the mapping list. Audit before/after. |
| `POST /api/settings/oidc/test` | Runs discovery against `issuer_url` and reports success or the specific cause: no saved issuer, issuer mismatch, DNS, timeout, certificate or HTTP status. Public sign-in errors stay generic. Does not sign anyone in. |

The redirect URI is `{controller_url}/api/auth/oidc/callback`, built from the
existing `controller_url` setting. If `controller_url` is empty, refuse to enable
OIDC and say why.

**Public routes (`classPublic`; sign-in and callback use the SSO rate limiter,
the config route the general API limiter):**

| Route | Effect |
|---|---|
| `GET /api/auth/oidc/config` | `{enabled, display_name}` for the login page. Nothing else. |
| `GET /api/auth/oidc/login` | Builds the authorization request and redirects (302) to the IdP. |
| `GET /api/auth/oidc/callback` | Handles the IdP redirect. |

**Login request.** Generate `state`, `nonce` and a PKCE verifier (S256). Store
them in a short-lived cookie `oidc_flow`: encrypted with
`security.Encrypt(cfg.EncryptionKey, …)`, HttpOnly, Secure per config,
**SameSite=Lax** (Strict would not be sent on the cross-site redirect back from
the IdP), Path `/api/auth/oidc`, Max-Age 10 minutes.

**Callback.**
1. Read and delete `oidc_flow`. Compare `state` in constant time. Reject an
   `error` parameter from the IdP with a generic message.
2. Exchange the code with the PKCE verifier (`golang.org/x/oauth2`).
3. Verify the ID token with `go-oidc`: issuer, audience = `client_id`, expiry,
   signature from discovery JWKS, and `nonce`.
4. Read `sub`, the email claim and the role claim. The role claim may be a
   string or an array of strings; anything else means "no values".
5. Compute the role: collect mapped roles for every claim value; pick `admin` if
   any mapping says admin, else `viewer`, else **deny** (`oidc_login_denied`,
   reason `no_role_mapping`).
6. Find the user by `(issuer, sub)` in `user_identities`. (Amended by ADR 0021:
   an existing account is matched by email only when the email is verified.)
   - Found: if inactive, deny. Sync the role if it changed. Update `last_login`.
   - Not found, and an account has the token's `email` (case-insensitive): link
     the identity when `email_verified` or `xms_edov` is true, the domain is
     allowed and the account has no identity from this issuer; audit
     `oidc_identity_link`, then continue as found. An unverified match is denied
     with `email_unverified`.
   - Not found and `auto_provision` on: check `allowed_email_domains`. If the
     email already belongs to another user, deny with reason `email_in_use`
     (an admin resolves it by linking, below). Otherwise create a user with
     `auth_source = 'oidc'`, the marker password hash, and the mapped role,
     plus the identity row.
   - Not found and `auto_provision` off: deny with reason `not_provisioned`.
7. Issue a session with `auth_method = "oidc"`, set the refresh cookie and
   redirect to `/login?sso=complete`. The frontend then calls `tryRestore`
   (refresh) to get the in-memory access token, as it does on page load.
8. Any failure redirects to `/login?sso_error=<code>` with a short code
   (`denied`, `provider_unavailable`, `invalid_response`). Details go to the
   audit log and zerolog, never to the URL.

**Linking an existing local account.** An admin can link: on the Users page,
"Link SSO identity" takes an `issuer` and `subject` (shown in the audit entry
for an `email_in_use` denial). Route `POST /api/users/{id}/identities`
(`classAdmin`), `DELETE /api/users/{id}/identities/{identityId}`. A linked local
user can then sign in either way; their role still comes from the mapping on
OIDC sign-in. **Owner decision:** whether OIDC sign-in should also be allowed to
change a linked *local* user's role, or whether it should deny when the mapped
role differs. Default: sync it, as for OIDC users, and audit `role_sync`.

**Why this meets "cannot self-escalate":** the role comes only from
`oidc_role_mappings`, which only an admin can edit; there is no default role;
identities are keyed on `(issuer, sub)` so an attacker who controls an email
address at the IdP cannot take over a local admin; and the IdP cannot name a
PosternProxy role directly.

**MFA and OIDC.** Local TOTP is not applied to OIDC sign-ins; the IdP owns MFA.
The docs tell the admin to require MFA in the IdP's sign-in policy. Checking
`amr`/`acr` claims is out of scope for v1.

**IdP outage.** Discovery runs on first use and is cached for 1 hour; failures
are not cached. A failed discovery only fails the OIDC routes. Local login does
not touch the OIDC code path at all, and there is no setting that disables
local password login in v1. This is the "retained local recovery login".

### Sessions, refresh and API tokens

- `auth_method` is recorded on the session for audit and future display.
- Refresh stays as is: a refresh token can only exist after a completed login
  (MFA included).
- API tokens are not subject to MFA. They can only be minted from a session, and
  sessions now require MFA where enrolled. State this in the docs.
- A password change, role change, deactivation, MFA disable or MFA reset logs
  out the user's sessions (existing trigger plus the new one).

### Route registry additions (`internal/api/route_auth_test.go`)

| Method | Pattern | Class |
|---|---|---|
| POST | `/api/auth/mfa/verify` | `classPublic` |
| GET | `/api/auth/oidc/config` | `classPublic` |
| GET | `/api/auth/oidc/login` | `classPublic` |
| GET | `/api/auth/oidc/callback` | `classPublic` |
| GET, POST, DELETE | `/api/account/mfa…` (5 routes above) | `classSession` |
| POST | `/api/users/{id}/mfa/reset` | `classAdmin` |
| POST, DELETE | `/api/users/{id}/identities…` | `classAdmin` |
| GET, PUT, POST | `/api/settings/oidc…` | `classAdmin` |

`TestDeclaredAuthIsEnforced` must pass for all of them (401 with no credential,
403 for a viewer on admin routes, 401/403 for an API token on session routes).

### Frontend

- `LoginView.vue`: after a `mfa_required` response, show a code field (with
  "Use a recovery code" toggle) and call `api/auth.ts` `verifyMfa`. If
  `GET /api/auth/oidc/config` says enabled, show a "Sign in with
  {display_name}" button that navigates (full page) to `/api/auth/oidc/login`.
  Handle `?sso=complete` (call `tryRestore`, then go to the dashboard) and
  `?sso_error=` (show a short message).
- `stores/auth.ts`: `login` returns either a session or a pending MFA challenge;
  add `verifyMfa`. Keep the token in memory only.
- Account security panel (next to change-password in `UsersView.vue`, or a new
  small `AccountSecurity` component used there): enroll (QR via `qrcode` plus
  the secret as text), confirm, show recovery codes once with copy/download,
  regenerate, disable. Hide it for OIDC users with a note that MFA is managed by
  the IdP.
- `UsersView.vue` (admin): columns or badges for auth source and MFA status;
  actions "Reset MFA" and "Link SSO identity" with confirmation dialogs.
- `SettingsView.vue` (admin): "Single sign-on" section with the provider fields,
  the read-only redirect URI with a copy button, a "Test connection" button and
  a mapping editor (claim value → role). Shared form logic in a composable under
  `src/composables`.
- Strong types in `types/index.ts`. No `any`.

### Documentation

New and updated pages under `docs/content/` (Hugo). Use `example.com`
placeholders and RFC 5737 addresses only.

- `authentication/_index.md` — overview: local accounts, MFA, SSO, recovery,
  how API tokens relate.
- `authentication/mfa.md` — enroll, sign in, recovery codes, admin reset,
  `posternproxy reset-mfa`, what happens after a JWT secret change.
- `authentication/oidc/_index.md` — generic OIDC setup: redirect URI, required
  scopes, the role claim and mapping model, "no mapping = no access",
  auto-provisioning, linking local accounts, requiring MFA at the IdP, IdP
  outage behavior, troubleshooting table (redirect URI mismatch, issuer
  mismatch including trailing slash, clock skew, missing role claim, `email_in_use`).
  Mention that Keycloak, Authentik and other standards-compliant providers
  work with the generic steps.
- `authentication/oidc/entra-id.md` — Microsoft Entra ID:
  - App registrations → New registration; platform **Web**; redirect URI
    `https://proxy.example.com/api/auth/oidc/callback`.
  - Certificates & secrets → new client secret; note its expiry date and that
    sign-in stops when it expires.
  - Issuer: `https://login.microsoftonline.com/<tenant-id>/v2.0`.
  - Recommended role source: **App roles** (e.g. `PosternProxy.Admin`,
    `PosternProxy.Viewer`), assigned under Enterprise applications → Users and
    groups; set role claim to `roles` and map those values.
  - Alternative: Token configuration → Add groups claim (emits group object
    IDs; map the IDs). Warn about group overage: past the token's group limit
    Entra omits the groups, so sign-in is denied. App roles avoid this.
  - Email: Entra's `email` claim may be missing; add it as an optional claim or
    set the email claim to `preferred_username`. Identity uses `sub`, not email.
- `authentication/oidc/okta.md` — Okta:
  - Applications → Create App Integration → OIDC → Web Application; sign-in
    redirect URI as above; assign users or groups on the Assignments tab.
  - Issuer: the org authorization server `https://<your-okta-domain>` or a
    custom one such as `https://<your-okta-domain>/oauth2/default`. Say which
    one the groups claim is configured on, since they differ.
  - Groups claim: org server → the app's Sign On tab, groups claim filter;
    custom server → Security → API → Authorization Servers → Claims, add
    `groups` to the ID token with a filter. Set role claim to `groups`.
  - Scopes: `openid profile email groups` where the custom server requires the
    `groups` scope.
- `authentication/oidc/auth0.md` — Auth0:
  - Applications → Create Application → Regular Web Application; Allowed
    Callback URLs as above.
  - Issuer: `https://<tenant>.<region>.auth0.com/` (the trailing slash is part
    of the issuer) or the custom domain.
  - Roles: Auth0 does not put roles in the ID token by default. Add a
    post-login Action that sets a namespaced custom claim, for example
    `https://posternproxy.example.com/roles`, from
    `event.authorization.roles`. Include the Action code. Set the role claim to
    that namespaced name. The claim-name validation regex above must accept it.
- Update `users/_index.md` (MFA status, auth source, reset and link actions),
  `administration/security-hardening.md` (replace the "2FA at the reverse
  proxy … see the roadmap" bullet with a pointer to the new pages and a
  recommendation to enroll every admin), and `administration/troubleshooting.md`
  (lost authenticator, IdP down, `sso_error` codes).
- The provider console steps must be checked against each vendor's current
  documentation when written; consoles change. Screenshots are optional and,
  if added, follow `docs/specs/documentation-screenshots.md`.
- `CHANGELOG.md` Unreleased: Added entries for MFA, OIDC and `reset-mfa`.

### ADR

`docs/adr/0019-management-authentication.md`, Proposed, and a row in
`docs/adr/README.md`. Decision: local TOTP with hashed recovery codes; one OIDC
provider with admin-defined role mappings and no default role; identities keyed
on `(issuer, sub)` with no email-based linking; local login always retained.
Record the rejected options: SAML, WebAuthn-only, email-based account linking,
role taken directly from an IdP claim, disabling local login.

## Increments

Each increment ends with `go run ./scripts/check` green and its tests committed.

1. **Foundations.** ADR 0019. Migration 014. `internal/security` TOTP and
   recovery-code helpers with table-driven tests (RFC 6238 vectors, ±1 step
   window, replay rejection, code normalization). Model fields.
2. **MFA backend.** Challenge flow in `Login` + `mfa/verify`; account MFA routes;
   admin reset; `reset-mfa` CLI; session `auth_method`; audit events; registry
   entries. Handler tests: enroll → confirm → login requires code; wrong code
   counts attempts and kills the challenge at 5; replayed code rejected;
   recovery code works once; disable/reset logs out sessions; API token cannot
   call `/api/account/mfa*`; users without MFA log in exactly as before.
3. **MFA frontend.** Login second step, account security panel, admin reset.
   Playwright tests in `frontend/e2e/` (enroll using a TOTP generated in the
   test from the returned secret, sign in with code, sign in with recovery code).
4. **OIDC backend.** Provider config service and admin routes (secret encrypted,
   redacted in responses and audit). Login/callback. Mapping and provisioning.
   Identity linking. Tests use an in-process fake IdP (`httptest.Server` serving
   discovery, JWKS from a generated RSA key, and a token endpoint) — no network
   in CI. Cases: happy path per role; no mapping → denied; claim value `admin`
   with no mapping → denied; string vs array claim; bad state; bad nonce;
   wrong audience; expired token; unknown `sub` with an email matching a local
   admin → denied, no link; inactive user → denied; role change in the IdP is
   synced on next login; issuer unreachable → OIDC fails, local login still
   works.
5. **OIDC frontend.** SSO button and return handling, Settings section with
   mapping editor and test button, Users page badges and link action. E2E for
   the settings form and login-page button (the redirect itself is covered by
   backend tests).
6. **Docs and release notes.** All pages above, changelog, hardening update.
   Update this spec's Status and record evidence for ADR 0019.

## Out of scope (v1)

- WebAuthn/passkeys (a natural follow-up using the same challenge step).
- An "MFA required" policy that forces enrollment for all users or admins.
- Multiple OIDC providers, SAML, SCIM provisioning.
- IdP-initiated sign-in, front- or back-channel logout.
- Enforcing MFA on API tokens.
- Per-account lockout for password login (the IP rate limit stays; MFA
  challenges have their own attempt cap).

## Owner decisions

Michael accepted all four defaults on 2026-12-12, recorded in ADR 0019.

1. TOTP library (`pquerna/otp`) or in-house implementation. Default: library.
2. Single OIDC provider in v1. Default: yes.
3. Whether OIDC sign-in syncs the role of a linked local account. Default: yes,
   audited.
4. `auto_provision` default. Default: on, with "no mapping = no access".

## Execution record

- 2026-12-12: Michael accepted ADR 0019 and the four default owner choices.
- Delivery follows increments 1-6 above; every criterion maps to its listed
  tests and the final full gate. Each increment depends on the preceding
  foundations; the complete UI/API journey is checked after integration.
- Independent foundations tests first failed on the five intended missing helper
  interfaces, then passed. One erroneous epoch boundary test was corrected by
  its independent author to match the accepted plus/minus-one-step window.
- Independent backend and browser acceptance tests were authored in a separate
  context. Backend behavior already passed when those tests were first run;
  no backend red result is claimed.
- Migration 014 preserves existing local accounts and adds only opt-in MFA and
  OIDC state. No provider is enabled and no MFA is enrolled by migration alone.
- All six increments are implemented in the working tree. Full-gate checks and
  eight browser scenarios pass; final evidence is recorded under
  `docs/evidence/0019-management-authentication.md`.
- Fresh review found an identity-unlink/session-issuance race and a frontend
  refresh regression. Both were fixed, covered by regression tests and
  independently rechecked. Session issuance also binds MFA enrollment identity
  to prevent stale proofs surviving reset and re-enrollment.
- Effective runtime controller URL is used for the redirect URI. Role-sync
  audit records carry the request's trusted client IP.
- Validation review found that OIDC role sync could demote the only active
  admin, with no supported way to restore the role. Role sync now refuses that
  sign-in (reason `last_admin`) and keeps the stored role; covered by
  `TestManagementOIDCRoleSyncKeepsLastAdmin`.
- No deployment or live-provider tenant validation is claimed.

## Pull request description draft

Add management TOTP MFA and OIDC sign-in while retaining local recovery login.
Password verification for enrolled users now creates a short-lived challenge;
only a valid authenticator or single-use recovery code issues a session. Account
security, administrator reset and CLI reset provide enrollment and recovery.

OIDC uses code flow with PKCE, state and nonce, verified ID tokens, explicit
administrator role mappings, and issuer/subject identities. No role mapping or
an email collision denies access. Settings and Users provide provider/mapping
configuration and explicit identity linking. Forward migration 014 preserves
existing local accounts. Provider setup and recovery guides ship alongside it.

Validation: `go run ./scripts/check`; eight Chromium authentication scenarios;
independent security follow-up and deterministic unlink/re-enrollment race tests.
See ADR 0019 and its evidence record. Live Entra ID, Okta and Auth0 tenants have
not been exercised; their guides were checked against vendor documentation.
A person opens the pull request and performs the final review.

