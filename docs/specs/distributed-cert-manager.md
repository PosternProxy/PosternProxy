# Distributed certificate manager: validator and serving roles decoupled

- **Status:** Built; not yet exercised end to end against a public ACME server.
  ADRs 0017 and 0018 stay Proposed until the owner accepts them. The feature lets one node complete a
  Let's Encrypt challenge on behalf of another node that cannot be validated
  directly, so internal / split-horizon-DNS deployments can run managed TLS
  without every proxy holding a direct, inbound-reachable path to the public ACME
  endpoint.
- **Size/zone:** large, security-sensitive. Introduces an ACME client in the
  controller, a challenge-responder path on managed servers, and a new
  certificate *source* feeding the existing per-server delivery. Touches the
  outbound-only agent model (ADR 0004), certificate isolation and the cert-writer
  contract (ADR 0009), config reconciliation (ADR 0008), generated Caddy TLS/auto-
  HTTPS (ADR 0001), and agent auth/provisioning paths. Requires extra review.
- **Requested by:** the owner — multi-server deployments where the proxies that
  serve traffic are not the proxies the public ACME endpoint can reach. Common in
  enterprise with **split-horizon DNS**: `service.example.com` resolves to an
  internal address (e.g. `10.20.30.40`) inside the corporate network but to the
  edge's public address (e.g. `203.0.113.10`) for Let's Encrypt, and the
  organisation has no DNS provider compatible with DNS-01.
- **Lead decision — the validator and the serving node are separate roles.**
  Today every Caddy both validates (answers the ACME challenge) and serves (ends
  up with the cert). This feature lets those be different nodes: a **validation
  node** proves domain control because it is the node the public ACME endpoint can
  reach; the **serving node** is the proxy that actually terminates TLS for
  clients and receives the issued certificate. The **controller** orchestrates
  issuance (it holds the ACME account and has outbound internet). The three roles
  collapse back to one box in the single-server / self-validate case.
- **Related:** ADR 0009 (certificate isolation, per-server key-safe delivery — the
  distribution channel this reuses), ADR 0004 (outbound-only agent — why certs
  route through the controller, never agent-to-agent), ADR 0008 (reconciliation —
  how issued/renewed certs activate), `internal/caddy/config.go` (auto-HTTPS vs
  assigned-cert split this plugs into), `internal/certstore` (where issued
  material is staged), `proxy-host-auto-https-bug.md` and
  `dev-server-autohttps-update-2026-11-28.md` (the current self-validate path this
  must not regress).

## Motivation

Today each managed Caddy obtains its own Let's Encrypt certificate and assumes it
has a direct, inbound-reachable path for the HTTP-01 / TLS-ALPN-01 challenge. That
holds for a single internet-facing proxy. It fails for the common enterprise shape:

- **One or more edge proxies** terminate the public perimeter and are what external
  DNS (and therefore Let's Encrypt) resolves to.
- **Several internal proxies** actually serve the applications to users inside the
  network. They have no inbound path from the public internet and are reached via
  **internal** DNS records that differ from the external ones.
- **DNS-01 is not available** — the organisation's DNS is not API-driven in a
  DNS-01-compatible way, or is managed by a team that will not delegate it.

In that topology the internal proxy cannot satisfy an ACME challenge itself, yet it
is the node that must present the certificate. The edge *can* satisfy the challenge
(external DNS points the hostname at it) but does not serve the site. The fix is to
let the edge validate **on behalf of** the internal node and have the resulting
certificate installed on the internal node. A very common sub-case: a **wildcard
external record** (`*.example.com → 203.0.113.10`, the edge) so that every internal
hostname validates at the edge without per-name external DNS changes, while
internal DNS points each name at its real internal proxy.

## The model: three roles

| Role | What it does | v1 location |
|---|---|---|
| **Issuance orchestrator** | Holds the ACME account, drives the order (new-order → challenge → finalize), talks to the public ACME endpoint. | The **controller** (assumed to have outbound internet). |
| **Validation node** | Answers the HTTP-01 challenge for the target hostname on `:80`. Must be the node the public ACME endpoint resolves the hostname to. | **Self** (the serving node itself) or a **selected remote node** (e.g. an edge). |
| **Serving node** | Terminates TLS for real clients; generates its own key, produces the CSR, and receives the signed certificate. | The managed server that hosts the proxy host. |

Because agents are outbound-only and never talk to each other (ADR 0004), nothing
moves node-to-node. The challenge instruction and the issued certificate both flow
**through the controller**: the controller tells the validation node what token to
serve, and the controller distributes the issued certificate to the serving node
over the same per-server, key-safe channel used for custom certs (ADR 0009). The
validation node is a *challenge responder*, not a certificate forwarder.

## First-version decisions (owner-set)

1. **The controller has outbound internet and is the ACME orchestrator.** v1 does
   not support an offline/dark controller relaying issuance through an edge; that
   is a later variant. The controller holds the single ACME account for the
   centrally-issued path.
2. **Per-server validation mode, with `self` and `remote`.** A managed server's
   configuration gains a validation mode:
   - **`self` (HTTP-01):** the server validates its own domains directly — the
     existing per-node behaviour, unchanged, so the single-server model and
     today's deployments do not regress.
   - **`remote`:** the server cannot validate directly; the operator selects
     **which other node** is the validator. The controller orchestrates issuance
     using that node as the HTTP-01 responder and delivers the certificate back to
     this server.
   This must support the **single-server** model (one server, `self`),
   **multi-server** (internal servers set to `remote` pointing at an edge), and
   **multiple edge nodes** (several candidate validators; each `remote` server
   selects one).
3. **HTTP-01 only in v1.** DNS-01 and TLS-ALPN-01 are deliberately out of the first
   version (see scope). The relay channel is HTTP-01 on `:80`.
4. **Validator resolves as the external record for the hostname.** The chosen
   validation node must be where the *public* DNS record for the hostname points.
   The expected and documented common case is a **wildcard external record**
   (`*.example.com`) pointing at the edge, with internal DNS overriding individual
   names to their real internal proxies.

## Configuration surface

**Per managed server (new):** a `tls_validation_mode` of `self` or `remote`, and
when `remote`, a `validator_server_id` naming another managed server. Default
`self` — a reapply on an unmodified fleet must produce byte-identical generated
config and take no new ACME action. The validator reference is validated: it must
be an enabled managed server, must not point at itself, and should warn if the
chosen validator is itself in `remote` mode (no validator chains in v1).

v1 scopes validation mode to the **server**, applying to every ACME-needing domain
that server hosts. A per-host override is a later refinement, not v1.

**UI:** on the server's settings, a validation-mode control (`self` / `remote`) and,
for `remote`, a validator-node picker listing the other enabled servers. Surface
the requirement from decision 4 inline: "the selected validator must be the public
DNS target for these hostnames." All mutations admin-only and audited (actor, IP,
before/after), per the security standard.

## Issuance flow (HTTP-01 relay)

For a serving node `S` in `remote` mode with validator `V`, hostname
`service.example.com`:

1. The controller determines `S` needs a certificate for the hostname (new host,
   missing cert, or renewal due).
2. **Key custody stays on the serving node.** `S` generates the private key and a
   CSR for the hostname; the private key never leaves `S`. Only the CSR (public)
   travels up to the controller. (See "Key custody" — this is the security win of
   decoupling validation from serving.)
3. The controller opens an ACME order for the hostname and receives the HTTP-01
   challenge token and key authorization.
4. The controller instructs `V` (over `V`'s outbound agent channel) to serve a
   transient route: `GET /.well-known/acme-challenge/<token>` → `<keyAuth>` on
   `:80`, matched to the target hostname. This is a scoped addition to `V`'s
   generated Caddy config; it coexists with whatever `V` already serves and does
   not make `V` an ingress for the site.
5. The controller tells the ACME endpoint to validate. External DNS resolves the
   hostname to `V` (the edge / wildcard target), the endpoint fetches the token
   from `V:80`, validation passes.
6. The controller finalizes the order with `S`'s CSR and receives the signed
   certificate chain.
7. The controller stages the certificate as a **managed cert source** and
   distributes it to `S` via the existing per-server, key-safe delivery
   (ADR 0009). `S`'s Caddy serves it exactly as it serves an assigned custom cert;
   auto-HTTPS self-management for that host is off on `S`.
8. The controller retires the transient challenge route on `V`.

In `self` mode, steps 4–5 target `S` itself and the existing local Caddy path is
used unchanged; the centrally-orchestrated path above is the `remote`-mode
behaviour.

## Key custody

Decoupling validation from serving yields a concrete security improvement, and v1
should take it: **the serving node generates its own keypair and CSR; the validator
never holds the key.** The controller relays only the CSR (public) and the signed
certificate (public) — there is effectively no secret to fan out for the
centrally-issued path, which is a stronger position than ADR 0009's custom-cert
path (where uploaded key material must be delivered). The private key is written
once, on the node that serves the site, honouring the ADR 0009 cert-writer
contract and the "no key fan-out" rule by construction.

## Challenge responder on the validator

The validator exposes **only** `/.well-known/acme-challenge/*` for the target
hostnames, as a controller-generated transient route on `:80`, present only for the
duration of an order. It never proxies the site and never terminates TLS for it, so
a validator does not become a second ingress. The route is part of the validator's
reconciled config (ADR 0008): it is added for issuance/renewal and removed
afterward, and a reconcile never leaves a stale challenge route behind.

## Renewal and liveness

Renewal repeats the flow on a schedule well ahead of expiry (renew with weeks of
validity remaining, not at the edge). The validator must be reachable at renewal
time. A validator being offline must **degrade gracefully**: the existing
certificate keeps serving until it actually expires, and the controller raises a
visible warning (validator unreachable, renewal pending) rather than failing the
serving node. Centralising the ACME account on the controller also centralises
rate-limit exposure to one account, which is easier to reason about than
per-node accounts.

## Where it plugs into the code

- `internal/caddy/config.go` — `BuildFullConfig` already splits hosts into
  auto-HTTPS (Caddy provisions via ACME) vs assigned-certificate. The
  centrally-issued certificate enters as an **assigned** certificate for the
  serving node, with that host excluded from local auto-HTTPS. The transient
  challenge route on the validator is a new, scoped `:80` route builder.
- `internal/certstore` — the issued chain + the CSR-matched key are staged through
  the existing store and runtime staging (`StageRuntime`, per-server delivery).
  Add a provenance marker distinguishing a **managed (ACME-issued)** entry from an
  uploaded custom one so renewal/retirement can target it.
- `internal/agent` (`protocol.go`, `hub.go`) — new controller→agent messages: serve
  a challenge token (validator) and the existing cert-writer delivery (serving
  node). Treat these as high-security agent-protocol changes (ADR 0004 /
  AGENTS.md) and keep the channel outbound-only.
- `internal/models` — the serving-node CSR/key generation and the server-level
  `tls_validation_mode` + `validator_server_id` fields, with a migration
  (`ALTER TABLE ADD COLUMN` with defaults) that leaves existing rows in `self`.
- Controller ACME client — new. Prefer reusing the ACME libraries already in the
  dependency tree via the pinned Caddy build (CertMagic / `acmez`) rather than a
  second ACME stack, to keep the supply-chain surface and behaviour consistent
  with Caddy's own issuance. The orchestrator must support an externally-supplied
  CSR (BYO-CSR finalize) so key custody can stay on the serving node.
- `internal/api/handlers` + `internal/api/route_auth_test.go` — any new endpoint
  (e.g. trigger issuance / inspect issuance status) must declare its auth class;
  per-server validation-mode fields on the existing server-update route need no new
  route.

## Scope and boundary

**In v1:**

- Per-server `self` / `remote` validation mode with a selected validator node.
- Controller-orchestrated HTTP-01 issuance with the validator as challenge
  responder.
- Serving-node key custody (BYO-CSR); certificate distributed via ADR 0009.
- Single-server, multi-server, and multi-edge topologies.
- Scheduled renewal with graceful degradation and a validator-unreachable warning.

**Out of v1 (future):**

- **DNS-01** as a second validation mode (the owner confirmed both HTTP-01 and
  DNS-01 are valid long-term; DNS-01 collapses the validation node back to "any
  node with the DNS credential" and adds wildcard issuance). Design the validation
  mode as an enum so DNS-01 is an added variant, not a rewrite.
- **TLS-ALPN-01** relay (contends with the validator's own `:443`; HTTP-01 is the
  v1 relay).
- **Offline/dark controller** that relays issuance through an edge (v1 assumes the
  controller has outbound internet).
- **Per-host validation override** (v1 is per-server).
- **Validator chaining** (a `remote` server acting as another's validator).

**Permanently out of scope:** weakening the outbound-only agent model (no
agent-to-agent transfer, no controller-dials-in); broadcasting key material; any
advanced-config escape hatch as the delivery mechanism; licensing-model changes.

## Acceptance criteria

1. A server left at the default `self` validation mode produces byte-identical
   generated config to today and triggers no new ACME activity; the single-server
   self-validate path is unchanged (asserted by an `internal/caddy` build test).
2. For a `remote` server with a selected validator, the controller completes an
   HTTP-01 order using the validator as responder and installs the resulting
   certificate on the serving node; the serving node serves it and never contacts
   the ACME endpoint itself. Exception: when a live server is switched to `remote`,
   each already-hosted domain stays on Caddy's own certificate management until its
   managed certificate is issued, so the switch does not interrupt HTTPS.
3. The serving node's private key is generated on the serving node and is never
   present on the validator or persisted unencrypted off the serving node; the
   controller handles only the CSR and the signed chain (asserted by test and by
   inspection of what crosses each agent channel).
4. The transient challenge route exists on the validator only during an order and
   is removed afterward; a reconcile never leaves a stale challenge route, and the
   validator never serves the site itself.
5. A validator that is unreachable at renewal does not break the serving node: the
   current certificate keeps serving and the controller surfaces a
   validator-unreachable / renewal-pending warning.
6. Validation-mode and validator-selection changes are admin-only and audited
   (actor, IP, before/after). The validator reference rejects self-reference, a
   chained validator and a non-existent server. (Servers have no disabled state.)
7. `go run ./scripts/check` passes; `npm run test:e2e` (from `frontend/`) passes;
   `CHANGELOG.md` Unreleased updated for the user-facing change.

## Implementation guide

This section is written for an implementer with **only** the repository and this
document — no access to the discussion that produced it, and no prior familiarity
with the codebase. This document is the single source of truth for the feature;
where it is silent, follow the repository's own conventions, and do not infer
intent from outside this spec.

### Start here (reading order)

1. `AGENTS.md` — governs everything below (checks, workflow, security, DRY, style).
2. `CONTRIBUTING.md` — how a change moves through the project (spec → decision →
   implement → check → PR).
3. The decisions this feature extends: `docs/adr/0004-outbound-only-agent.md`,
   `docs/adr/0009-certificate-isolation.md`,
   `docs/adr/0008-config-reconciliation.md`, `docs/adr/0001-caddy-data-plane.md`.
4. This spec, in full, before writing code.

### Ground rules (non-negotiable)

- Work on a branch off `master`; never commit to `master`. Prepare the branch and
  a draft PR **description** — a human opens every PR; do not open or push PRs.
- Keep this and any spec model-neutral and infra-neutral: address "the
  implementer", **name no AI model or vendor** in committed files, and use
  `example.com` and RFC 5737 ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) plus private ranges for internal examples. Redact real hosts,
  IPs and domains.
- Agent-protocol, provisioning and certificate paths are high-security
  (ADR 0004, ADR 0009). Any change here gets extra scrutiny and preserves the
  outbound-only model and the key-safe cert-writer contract. Never add an
  agent-to-agent or controller-dials-in path.
- Follow the `AGENTS.md` security standards: parameterized SQL only, encrypt
  sensitive data at rest with the project's AES-256-GCM helpers, constant-time
  secret comparison, no secrets in logs, audit every mutating/privileged action
  (actor, IP, before/after), and declare each new route's auth class.

### How to run the checks (exact commands)

- Full gate (gofmt, vet, staticcheck, complexity/size limits, tests, gosec,
  govulncheck, gitleaks, and the frontend type-check/lint/build/audit):
  `go run ./scripts/check` — scope with `-go` or `-frontend`, add `-race` for the
  Go race detector. This is the single command CI enforces; a green local run is
  what CI checks.
- Browser acceptance suite (Playwright, **not** part of `scripts/check`): from the
  `frontend/` directory, `npm run test:e2e`.
- The gate refuses to run on `master` with uncommitted changes — work on a branch.

### Data model (concrete)

Add two columns to the `servers` table in a new migration
`internal/database/migrations/012_server_tls_validation.sql`, following the
`ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT ...` pattern in
`007_server_trusted_proxies.sql` (SQLite requires a default on an added column):

```sql
-- TLS validation mode: 'self' (this server validates its own domains, the
-- existing per-node behaviour) or 'remote' (a selected validator node answers
-- the ACME challenge on this server's behalf). Existing rows default to 'self'.
ALTER TABLE servers ADD COLUMN tls_validation_mode TEXT NOT NULL DEFAULT 'self';

-- When tls_validation_mode = 'remote', the servers.id of the validator node;
-- NULL in 'self' mode.
ALTER TABLE servers ADD COLUMN validator_server_id INTEGER;
```

Mirror these on the `Server` struct in `internal/models/server.go` (e.g.
`TLSValidationMode string` and `ValidatorServerID *int64`), as `007`'s trusted-
proxy columns are mirrored there. Validation: `tls_validation_mode` ∈
{`self`,`remote`}; a `remote` server must set `validator_server_id` to an enabled,
existing, *other* server — reject self-reference and a validator that is itself in
`remote` mode (no chaining in v1).

### API and UI surface

- The validation-mode fields extend the existing per-server update path — the same
  admin-only surface that handles trusted proxies today (`TrustedProxyConfig` /
  `TrustedProxyUpdate` in `internal/models/server.go` and the server handlers). A
  per-server field on that route needs **no** new route.
- Any genuinely new endpoint (e.g. trigger issuance, inspect issuance status) must
  be registered with its auth class in `internal/api/route_auth_test.go`, or the
  build fails. Model it admin-only (`RequireAdmin`).
- UI: on the server's settings/Security area, a validation-mode control
  (`self`/`remote`) and, for `remote`, a picker listing the other enabled servers.
  State inline that the selected validator must be the public DNS target for these
  hostnames. Vue 3 `<script setup>` + Composition API + Tailwind; reuse existing
  composables and the central API error handling.

### Reference points in the code

- `internal/caddy/config.go` — `BuildFullConfig`, the auto-HTTPS vs assigned-cert
  partition (`partitionProxyHosts`, `buildNormalProxyRoutes`) and `BuildTLSApp`.
  A centrally-issued certificate enters as an **assigned** cert on the serving
  node, with that host excluded from local auto-HTTPS. Add a new, scoped `:80`
  challenge-route builder for the validator (host matcher +
  `/.well-known/acme-challenge/*` → static key-authorization response).
- `internal/certstore/store.go` — `Save`, `StageRuntime`, `PruneRuntime`; reuse the
  per-server staging/retirement and add a provenance marker distinguishing a
  **managed (ACME-issued)** entry from an uploaded custom one so renewal and
  retirement can target it.
- `internal/agent/protocol.go`, `internal/agent/hub.go` — add a controller→agent
  "serve this challenge token" message for the validator, and reuse the existing
  cert-writer delivery for the serving node. Outbound-only; high-security review.
- `internal/models/server.go` — the validation-mode/validator fields (above).
- `internal/models/proxy_host.go` — `HTTPOnly` and `CertificateID` show how
  TLS-shaping fields already thread through generation; the serving-node key/CSR
  generation attaches to the host's issuance.
- Controller ACME client — **new**. Reuse the ACME libraries already pulled in via
  the pinned Caddy build (CertMagic / `acmez`) rather than adding a second ACME
  stack, and use their bring-your-own-CSR finalize path so the serving node's key
  never leaves it. Do not weaken the pinned-build contract (ADR 0006) if the build
  graph changes.
- `internal/api/handlers/certificates.go` + `internal/api/route_auth_test.go` —
  issuance status/trigger endpoints, if added, declare an auth class.

### Candidate ADRs

Record these under `docs/adr/` (status **Proposed** until validated), model-neutral:

1. **Validator / serving role decoupling and controller-orchestrated issuance** —
   certificates may be validated by a different node than serves them; issuance
   routes through the controller (never agent-to-agent); the serving node holds
   its own key (BYO-CSR). Extends ADR 0004 and ADR 0009.
2. **Validation-mode model** — the per-server `self`/`remote` enum and the forward
   path to DNS-01 as an added variant.

### Definition of done

Acceptance criteria met; `go run ./scripts/check` green and `npm run test:e2e`
(from `frontend/`) green; `CHANGELOG.md` Unreleased updated for the user-facing
change; ADRs recorded; branch pushed with a draft PR description for a human to
open.

## Evidence limits

The validator must genuinely be the public DNS target for the hostnames, or
HTTP-01 validation fails — this is an operator responsibility the UI should state,
not something the controller can verify from inside the network (split-horizon DNS
means the controller's own resolution may differ from the public endpoint's). The
feature does not reduce the attack surface of the edge: a node acting as validator
still exposes `:80` to the public endpoint for the challenge path. Renewal depends
on the validator being reachable on a schedule; the graceful-degradation warning is
load-bearing for operability. Centralising the ACME account concentrates rate-limit
and account-key risk on the controller — acceptable for v1 and called out so it is
a deliberate choice, not an accident.
