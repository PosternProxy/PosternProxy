# PosternProxy Threat Model

- **Scope:** the controller binary, the outbound agent, SSH provisioning, and the
  Caddy data plane, as shipped on `master`.
- **Status:** living document (Agent804 Security increment SE-1). Update it when a
  trust boundary, asset, or control changes.
- **Not covered:** the security of the operator's own network, host OS, and
  identity provider; volumetric denial of service; physical access.

This model exists because the project handles the three things that trigger a
real security review: **stored SSH credentials**, **control of remote
infrastructure**, and an **externally reachable** data plane. Each is treated as
a first-class surface below.

## System model and trust boundaries

```
                 operator browser / API client
                           │  (HTTPS, JWT/API token, CSRF)
                           ▼
   ┌───────────────────────────────────────────────┐
   │  Controller (single Go binary)                 │
   │   - management API + embedded SPA              │
   │   - SQLite state (sessions, tokens, configs)   │
   │   - secrets at rest (AES-256-GCM, KEK from     │
   │     the JWT secret)                            │
   └───┬───────────────┬───────────────────┬────────┘
       │ local admin   │ outbound WS        │ SSH (provisioning)
       │ socket        │ (agent dials in)   │
       ▼               ▼                    ▼
   Local Caddy     Remote agent         Remote host
   (data plane)    + remote Caddy       (OS, sshd)
       │
       ▼
   internet visitors (data plane only)
```

Trust boundaries (each is a point where data or control crosses between parties
with different privilege):

1. **Operator ↔ management API** — authenticated, same-origin SPA or API token.
2. **Controller ↔ agent** — the agent always dials out to the controller over a
   WebSocket (ADR 0004); the controller never connects inbound to a managed
   host for runtime control.
3. **Controller ↔ local Caddy admin API** — a privileged local control channel.
4. **Controller ↔ remote host over SSH** — used only for provisioning, with
   stored credentials.
5. **Internet ↔ Caddy data plane** — untrusted visitor traffic, proxied by
   Caddy, never by the controller.

## Assets

| Asset | Why it matters |
|---|---|
| JWT secret | Root secret: signs access tokens **and** derives the AES-256-GCM key for all data at rest. Its compromise is catastrophic; its loss is unrecoverable for encrypted records. |
| Admin sessions / refresh tokens | Full control of the management plane. |
| API tokens | Scoped (`read`/`write`/`admin`) programmatic access. |
| Agent tokens / join tokens | Authenticate a remote agent; authorize a host to enroll. |
| Stored SSH credentials | Shell access to managed hosts. |
| TLS private keys and certificates | Impersonation of proxied sites if leaked. |
| SQLite state | Sessions, tokens, hosts, and encrypted material. |
| Caddy configuration | Determines what is proxied and how; tampering redirects traffic. |
| Audit log | Forensic record of privileged actions. |
| Backups | A portable copy of the above. |

## Actors and attacker positions

- **Admin / viewer operator** — trusted, least-privilege split (`RequireAdmin`
  gates mutations and sensitive reads).
- **API-token client** — trusted within its scopes.
- **Remote agent** — semi-trusted: authenticated, but runs on a host the
  controller does not fully control.
- **Internet visitor** — untrusted; reaches only the data plane.
- **Attacker positions considered:** network MITM between controller and agent;
  a compromised managed host; a stolen token or session; a malicious visitor;
  and a local attacker on the controller host.

## Attack surfaces, threats, and mitigations

Each surface lists the concrete threats, the control that mitigates each (with
the ADR or code that implements it), and the residual risk.

### 1. Management API and session authentication

- **Threats:** credential stuffing; session theft/replay; CSRF; privilege
  escalation (viewer acting as admin); token scope abuse.
- **Mitigations:** short-lived JWT access tokens with refresh rotation and
  server-side session validation (`internal/auth`, `internal/services`); refresh
  replay is rejected and logout revokes sessions; CSRF double-submit on unsafe
  methods (`internal/security/csrf.go`); `RequireAdmin` on privileged routes and
  `RequireManagementScope` mapping method→scope (`internal/auth/middleware.go`);
  **every route's auth class is enforced by a test**
  (`internal/api/route_auth_test.go`); login and API rate limits
  (`internal/security` rate limiter).
- **Residual:** a stolen, unexpired access token is usable until it expires or
  the session is revoked; the operator's browser integrity is assumed.

### Management MFA and external identity

- Local TOTP enrollment secrets and OIDC client secrets are encrypted with the
  existing root-derived key. Recovery codes and challenge tokens are stored
  only as hashes. Accepted TOTP steps, recovery use and challenge consumption
  are transactional, with a five-failure challenge cap and five-minute expiry.
- Password verification for an enrolled account yields a challenge without
  issuing a session. Account MFA operations require an interactive session,
  CSRF protection and the specified password/code proof. Admin reset excludes
  self-reset; shell recovery is audited with actor `cli`. Disabling/resetting
  MFA clears codes and revokes sessions.
- OIDC treats the provider as an external trust boundary. Code flow uses PKCE,
  state and nonce, and verifies token signature, issuer, audience and expiry.
  Only explicit administrator mappings grant roles; no mapping denies access.
  Identities use issuer and subject. A first sign-in links an existing account
  only by a provider-verified email (ADR 0021); an unverified match is refused.
  Identity
  existence is checked when issuing an SSO session, closing unlink races.
- Local login does not depend on provider discovery. OIDC flow cookies use
  HttpOnly and SameSite=Lax for the return redirect, while refresh cookies
  retain SameSite=Strict. Production discovery requires HTTPS.
- Residual: the provider controls authentication and asserted claim membership;
  administrators must require provider MFA. Linked local roles synchronize on
  SSO login. Root-secret loss makes TOTP secrets unreadable. API tokens remain
  bearer credentials without per-use MFA. No forced enrollment, provider MFA
  claim enforcement or federated logout is implemented in v1. See ADR 0019 and
  the authentication guide for recovery and operational limitations.

### 2. Agent enrollment and the WebSocket channel

- **Threats:** forged agent; brute-force of the agent token; replay of a join
  token to enroll a rogue host; MITM on the agent link.
- **Mitigations:** agent and join tokens are bcrypt-hashed at rest
  (`internal/services/api_token.go`, `internal/services/join_token_service.go`);
  join is one-time (`ErrServerAlreadyJoined`); agent tokens carry only the
  `agent` scope and are rejected on REST routes; the agent WebSocket is
  rate-limited per source IP to make bcrypt brute force impractical
  (`internal/api/router.go`); the outbound-only model (ADR 0004) means a managed
  host never needs an inbound control port.
- **Residual:** transport confidentiality/integrity on the agent link depends on
  the deployment terminating TLS correctly; a compromised agent host can misuse
  its own token until revoked (see blast radius below).

### 3. SSH provisioning and stored credentials

- **Threats:** theft of stored SSH credentials; using the controller as a pivot
  to managed hosts; connecting to an impersonated host.
- **Mitigations:** SSH credentials are encrypted at rest with AES-256-GCM under
  a PBKDF2 key derived from the JWT secret (`internal/security/encrypt.go`,
  `internal/config/config.go`); provisioning is a distinct, admin-only surface
  (`/api/servers/{id}/provision`, `RequireAdmin`); provisioning is outbound from
  the controller and separate from runtime control.
- **Residual:** the controller can reach every managed host it provisions, so a
  full controller-host compromise exposes that reach; host-key trust policy for
  outbound SSH is a deployment responsibility.

### 4. Certificate and key material

- **Threats:** a leaked private key enabling site impersonation; key material
  fanning out to servers that should not hold it.
- **Mitigations:** certificates are selected and delivered **per server**, not
  broadcast, with a defined key-safe delivery contract (ADR 0009); stored cert
  and key bytes are encrypted at rest (`internal/certstore/store.go`).
- **Residual:** a host that legitimately holds a certificate can read its own
  key; delivery security depends on the agent channel (surface 2).

### 5. Secrets at rest and the JWT-secret root

- **Threats:** offline decryption of exfiltrated SQLite state; catastrophic loss
  or rotation of the root secret.
- **Mitigations:** AES-256-GCM with per-record random nonces; PBKDF2-HMAC-SHA256
  at 600k iterations (`internal/security/encrypt.go`); the key never leaves
  process memory and is derived at startup from the JWT secret.
- **Residual (important):** the JWT secret is a **single root of trust** — it
  both signs sessions and derives the data-at-rest key. It must be kept secret,
  stable, and backed up: disclosure compromises sessions and stored secrets
  together, and changing or losing it makes existing encrypted records
  unreadable. A fixed derivation salt means equal passphrases derive equal keys
  across installs; the high-entropy auto-generated secret is what keeps this
  safe.

### 6. Configuration apply and history

- **Threats:** tampering that silently diverts proxied traffic; a rollback
  reintroducing a vulnerable config; false confidence that a push took effect.
- **Mitigations:** a desired/applied model with per-server revisions and
  acknowledged apply (ADR 0008) so the controller reflects real apply state, not
  just a database write; config-history snapshots are encrypted at rest
  (`internal/services/config_history.go`); rollback is admin-only.
- **Residual:** an admin (or stolen admin credential) can still push a harmful
  config; this surface relies on surface 1 holding.

### 7. Data plane and client identity

- **Threats:** spoofed client IP via forged forwarding headers; exposure of the
  Caddy admin API; the controller being drawn into request processing.
- **Mitigations:** visitor identity is derived as a trusted client IP, separate
  from the socket peer, honoring forwarding headers only from configured trusted
  proxy CIDRs (ADR 0007, `internal/security`); chi was upgraded to close an
  `X-Forwarded-For` spoofing advisory; all proxying/TLS is delegated to Caddy
  (ADR 0001) — the controller is not in the data path.
- **Residual:** an over-broad trusted-proxy list re-enables IP spoofing; the
  Caddy admin API must be bound to a trusted local interface by the deployment;
  the optional Coraza WAF is off until enabled and does not replace an edge
  filter for volumetric attacks.

### 8. Supply chain and installation

- **Threats:** a tampered Caddy build or runtime asset; a backdoored dependency.
- **Mitigations:** Caddy is built reproducibly from a pinned contract and
  verified in the artifact (ADR 0006); downloaded assets are checked against the
  release's SHA-256 manifest; `govulncheck`, `gosec`, and `gitleaks` run in the
  single check command and in CI; the installer configures systemd sandboxing,
  fail2ban, and unattended security updates.
- **Residual:** trust in the upstream Go toolchain and module ecosystem; the
  project-maintained `http_ntlm` fork (ADR 0013) is an additional maintenance
  surface.

### 9. Backups

- **Threats:** a backup leaking all secrets; a malicious backup imported to
  seize control.
- **Mitigations:** backups use a portable, versioned, **encrypted** format that
  restores to a clean install (ADR 0010); import/restore are admin-only.
- **Residual:** backup confidentiality reduces to the backup passphrase and the
  operator's handling of the backup file.

### 10. Audit logging

- **Threats:** privileged actions going unrecorded; tampering to hide activity.
- **Mitigations:** mutating and privileged operations are audit-logged with
  actor, IP, and before/after where applicable (`internal/services` audit
  service); non-admins cannot read the audit log (`RequireAdmin`).
- **Residual:** the audit log shares the controller's database, so a full
  controller-host compromise can alter it; off-host log shipping is a deployment
  choice.

### 11. Security events and access logs

Proposed in ADR 0020; specified in
`specs/security-events-and-access-logs.md`. Slices 1 (security events) and 2
(access logs) are built and ship in v0.2.1-beta; adding a client to an access
list from an event (slice 3) is not built.

- **Threats:**
  - a compromised agent submits forged events, for another server or crafted to
    bait an admin into allowing an attacker's address;
  - visitor addresses and paths become personal data at rest on every node and
    at the controller;
  - log volume is used as a denial-of-service lever against small nodes or the
    controller;
  - log viewing opens a new read path into the system, including a new
    request the controller sends each agent for a page of its access log;
  - Caddy's access-log filter removes named fields rather than keeping named
    ones, so a field added by a future Caddy release would be written unless
    something catches it.
- **Mitigations:**
  - events are attributed to the authenticated server only, every field is
    re-validated at the controller, and a record naming another server's host
    is dropped;
  - events never act: an access-list change from an event is an ordinary,
    audited admin action, and the review shows the source server;
  - no request bodies, headers, query strings or secrets are recorded, and
    secret-looking path segments are redacted before a record is written or
    sent;
  - per-host access logging is off by default, retention is bounded at the
    controller and on each node, and masking access-log addresses is an
    operator opt-in;
  - a server may report only the categories its own Caddy produces (access
    list, rate limit, WAF, certificate); sign-in and agent-connection events
    come only from the controller, and an event dated more than five minutes
    ahead or with an outsized repeat count is refused;
  - fixed batch sizes, and per-category limits on the categories visitor
    traffic drives;
  - viewing is admin only, filters are constrained, and the API exposes no
    filesystem path or journal access;
  - an access-log request names a host and a cursor only, never a file; the
    agent reads its own fixed log path, the reply is attributed to the server
    asked, and a reply naming another server's host is dropped;
  - at most two log requests per server are outstanding, further ones are
    refused as busy rather than queued, and a page is capped at 500 rows and
    1 MiB, so log viewing cannot crowd configuration out of the agent channel;
  - access-page and security-report arrays are bounded during JSON decoding,
    before oversized record counts can allocate controller memory; the hub
    reads only correlation metadata before handing a page to its waiter;
  - access logs record only time, host, method, path without query string,
    status, duration, bytes and the trusted client address; when masking is on
    the address is masked as Caddy writes the row, so the node never stores the
    full address; the pinned-Caddy integration test fails on any other field,
    and the reader re-validates every field before a row leaves the node;
  - access records are kept out of Caddy's default log, so they do not reach
    the system journal;
  - both request-log sinks remove headers and queries before writing to disk
    and conservatively redact path segments of at least 20 characters,
    including long word slugs; raw certificate error text is replaced with a
    fixed reason, and issuer details are omitted; certificate events received
    from agents are restricted to the same fixed reason before storage;
  - queued control messages take priority over log operations on both ends of
    the agent connection; log requests have separate bounded queue capacity,
    saturation counters are visible in Access Logs, and disconnects cancel
    pending log responders;
  - live tail is the browser repeating an ordinary page request every two
    seconds, so nothing keeps running on a node after the view closes, the
    connection drops or the 10-minute limit passes;
  - an agent too old to answer log requests is never sent one.
- **Residual:**
  - a server whose Caddy cannot open a log file keeps serving without that log,
    so refusals there are enforced but not recorded; the configuration status
    names the logs that are off on every management page until they work;
  - a compromised agent can still report misleading events about its own
    server's traffic, and can flood certificate events, which have no
    per-category limit, so older events reach the 50,000-event limit sooner;
  - full client addresses are kept by default, so a controller database or node
    disk compromise exposes recent visitor addresses within the retention
    limits;
  - turning masking on does not rewrite rows already written; they keep full
    addresses until they age out of retention;
  - upgrading does not sanitize existing log files; records written before
    the write-time filters were added remain on disk until retention removes
    them, although readers sanitize paths before returning rows;
  - an admin can raise a server's access-log retention (up to 10 GB and 90
    days), which raises that node's exposure accordingly.

## Security assumptions

The design is sound only while these hold:

1. The JWT secret is high-entropy, kept private, kept stable, and backed up.
2. The Caddy admin API is bound to a trusted local interface, not exposed.
3. The trusted-proxy CIDR list is kept narrow.
4. The controller host and the operator's browser/identity are not compromised.
5. Managed hosts are trusted to the extent the operator provisions them; a
   compromised managed host is contained to its own agent/SSH reach.
6. Internet-facing deployments add edge filtering when their threat model
   requires it. The optional per-host Coraza WAF inspects HTTP and stays off
   until an administrator enables it.

## Residual risks and non-goals

- **Controller-host compromise is the worst case:** it exposes the JWT secret
  (hence sessions and all encrypted secrets), SSH reach to managed hosts, and
  the audit log. Harden and monitor the controller host accordingly.
- **Root-secret coupling:** signing and encryption share one secret by design;
  separating them is a future option, not a current control.
- **Beta status:** some hardening is still planned; see
  `docs/content/administration/beta-limitations.md`.
- **Explicit non-goals:** volumetric DoS, physical security, and the security
  of third-party identity providers. The optional Coraza WAF is request
  inspection, not DDoS absorption.

## References

- Security policy and architecture summary: [`SECURITY.md`](../SECURITY.md)
- Deployment hardening: [`docs/content/administration/security-hardening.md`](content/administration/security-hardening.md)
- Decisions: ADRs 0001, 0004, 0006, 0007, 0008, 0009, 0010, 0013 in
  [`docs/adr/`](adr/README.md)
