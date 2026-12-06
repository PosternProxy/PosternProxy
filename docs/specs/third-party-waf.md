# Third-party WAF: build Coraza, document Cloudflare and CrowdSec

- **Status:** Accepted direction. The Coraza MVP is implemented in
  [coraza-waf-mvp.md](coraza-waf-mvp.md) (ADR 0016). This note stays the option
  analysis: **build Coraza** as a native, embedded feature, and **document
  Cloudflare and CrowdSec** as external layers rather than integrating them into
  the controller. Native CrowdSec integration is deferred (see the lead decision).
- **Size/zone:** large, security-sensitive. The Coraza build touches the pinned
  Caddy build contract (ADR 0006), generated Caddy config, per-host schema, and
  the multi-server reconciliation path (ADR 0008). Requires extra review. The
  Cloudflare/CrowdSec work is documentation only.
- **Requested by:** the owner — the feature map lists bringing WAF-class
  functionality to PosternProxy via third parties, so the proxy is useful for
  internet-facing deployments without forcing a CDN dependency.
- **Lead decision — embed vs. install separately:** embed a filtering layer only
  when it is a Caddy module (in-process, per-request, living in the config plane
  the controller already owns); keep it external when it is a stateful daemon with
  its own lifecycle and network. **Coraza** is a Caddy module → build it in.
  **CrowdSec** is a daemon (agent + Local API + hub) whose enforcement runs at the
  OS/firewall layer → install it separately, in the same slot as the fail2ban the
  hardened installer already sets up, and document it. **Cloudflare** is already
  external → document it. Candidate ADRs: (1) Coraza as a pinned in-process module
  and how its ruleset is distributed/reconciled; (2) the embed-vs-external
  principle itself. No licensing changes; keep the dual-licensing and
  outbound-only-agent constraints intact.
- **Tracking:**
  [issue #6 — Optional WAF, Coraza + OWASP CRS](https://github.com/PosternProxy/PosternProxy/issues/6)
  is resolved by **building** the Coraza feature (below).
  [issue #7 — Optional CrowdSec remediation](https://github.com/PosternProxy/PosternProxy/issues/7)
  is resolved for now by **documenting** CrowdSec as an external layer; native
  controller integration is deferred. Closely related:
  [issue #5 — per-host rate-limit / timeout policy presets](https://github.com/PosternProxy/PosternProxy/issues/5),
  which adds per-host security knobs through the same proxy-host model and UI
  surface and should reuse whatever per-host "security policy" shape the Coraza
  work establishes.
- **Related:** `README.md` security model (names Cloudflare, CrowdSec, Coraza),
  `docs/content/administration/security-hardening.md` (origin access, logging,
  volumetric DoS as an explicit non-goal), `access-list-ip-feeds.md` (origin
  lockdown behind a CDN — the complementary control that already shipped).

## Motivation

PosternProxy delegates traffic to Caddy and ships no WAF. Today the documented
answer for threat filtering is "put a CDN in front" (Cloudflare). That is correct
for public, internet-scale services but has two costs: it forces a third-party
account and routes all visitor traffic through an external network, and it does
nothing for the deployments where no edge exists at all — internal, air-gapped,
or private-overlay (VPN) topologies where the proxy is reached over a private
network rather than the public internet.

Coraza and CrowdSec let an operator run a threat-filtering layer **on the proxy
itself**, self-hosted, with no visitor traffic leaving the host. This spec records
what each provides, what it cannot, and the resulting decision: build Coraza into
the controller, and document Cloudflare and CrowdSec as external layers.

## What each layer is (and is not)

The three are complementary, not interchangeable, and no on-host layer replaces a
CDN edge.

| Capability | Coraza (OWASP CRS) | CrowdSec | CDN edge (Cloudflare) |
|---|---|---|---|
| App-layer request inspection (SQLi, XSS, path traversal, LFI/RFI) | Yes — the CRS ruleset | No | Yes |
| IP reputation / crowd-sourced blocklists | No | Yes | Yes |
| Behavioural detection (brute force, scraping, credential stuffing) | No (per-request only) | Yes (stateful scenarios over logs) | Yes |
| Volumetric DoS (L3/L4) absorption | **No** — runs on the host being protected | **No** — can ban peers, packets still arrive | Yes (absorbed off-host) |
| Origin IP hiding | **No** | **No** | Yes |
| Fully self-hosted, no visitor traffic leaving the host | Yes | Engine yes; blocklist is community (sharing is opt-in) | No |

The decisive limit: **on-host layers run on the host they protect, so they cannot
absorb volumetric floods or hide the origin.** The flood or scan still reaches the
box; these layers only decide to drop it sooner. Volumetric DoS and origin hiding
stay out of scope exactly as the hardening doc already states. Together, Coraza +
CrowdSec cover roughly what a CDN's *WAF feature* does (signature filtering plus
IP-reputation and behavioural blocking), self-hosted — which is the value for the
no-CDN and defence-in-depth cases.

## Why Coraza embeds and CrowdSec does not

The deciding factor is the shape of the software, not the feature:

- **Coraza is a Caddy module** (`coraza-caddy`), built to run in-process in Caddy,
  per-request, inline in the request path where Caddy already sits. It drops into
  the per-host handler chain and its whole management surface is generated config
  — the plane the controller already owns and reconciles. Embedding is its native
  shape, and it brings no external account, network, or second process. Only its
  CRS rule files need distributing, which the controller can ship like config.
- **CrowdSec is a daemon** (agent + Local API + parsers + scenarios) whose value
  comes from the external hub, and whose enforcement (the firewall bouncer) acts
  at the OS/nftables layer, outside Caddy config and outside reconciliation.
  Embedding it means owning a whole subsystem and its lifecycle. It belongs in the
  same slot as the fail2ban the installer already configures: installed
  separately, with PosternProxy documented to work alongside it.

CrowdSec's enforcement *could* be an in-process Caddy bouncer module, but the
brain (the engine) is still external, so that would not remove the separate
install — it only adds controller surface. Hence: embed Coraza; document CrowdSec.

## The central constraint for the Coraza build: pinned build + reconciliation

Two existing architecture decisions shape the build, and are the reason "just add
the module" is not the real work:

1. **Pinned Caddy build (ADR 0006).** Caddy is built with xcaddy from a single
   pinned contract (`internal/caddybuild/build.sh`, `scripts/build.ps1`), and
   every artifact is verified against the pinned module IDs and versions
   (`internal/caddybuild/verify.go`) before install. A stock third-party Caddy
   binary will not pass verification. Coraza must be added to the pinned contract
   in every consumer — the same path NTLM took (ADR 0013).
2. **Config reconciliation (ADR 0008).** The controller generates Caddy config and
   reconciles desired vs applied state across servers. A hand-edited Caddyfile is
   overwritten on the next apply. So the per-host WAF setting must be a first-class
   model field that flows through generation, the API, the UI, audit, and the
   agent push — not an advanced-config escape hatch.

The Caddy wiring itself is small. The per-host handler chain in
`internal/caddy/routes.go` (`BuildProxyHostRoute`) is already an ordered list of
handlers — rate-limit, headers, subroute. A request-inspection handler is one more
entry inserted before the subroute, mirroring `buildRateLimitHandler`. That is
roughly 10% of the work; the other 90% is the product surface and ruleset
distribution.

## Build: Coraza (native, in-process request WAF)

Resolves [issue #6](https://github.com/PosternProxy/PosternProxy/issues/6). Adds
`corazawaf/coraza-caddy` to the build and emits a WAF handler per host. The issue
sets the behavioural contract: off by default, **detection mode first** (log
matched CRS rule IDs without blocking), scoped per-host exceptions, and clean
activation, ruleset-update, and rollback behaviour.

**Build / supply-chain.** Extend the pinned contract: add the module and version
to `internal/caddybuild/build.sh` and `scripts/build.ps1`, the verifier
(`verify.go`), `version.go`, and the build fixtures/tests. Well-trodden (NTLM did
it). Coraza is a heavier dependency; expect the gosec/govulncheck surface to grow
and need review.

**Ruleset distribution (the genuinely new mechanism).** Coraza needs rules to
enforce — the OWASP Core Rule Set plus a base config. These rule files must be
pinned to a known version, shipped to every managed server, and kept in step with
the agent/Caddy version, then referenced by the generated config. This is new
distribution plumbing alongside the existing config push, not just a module pin,
and it is the main risk and cost. Decide: embed a pinned CRS in the controller and
distribute it like config, versioned with `as_of`-style provenance.

**Config / model / API / UI.** A `buildCorazaHandler(h)` in `routes.go` inserted
before the subroute; a `Handler`/type addition in `internal/caddy/types.go`.
Per-host fields: enable, and mode (detection-only vs blocking) at minimum.
Standard surface each field multiplies into — model + migration, API
(create/update already admin; no new route needed for a per-host toggle, so no
`route_auth_test.go` change unless a rule-management endpoint is added),
validation, generation, reconciliation, Vue control on the host's Security/SSL
tab, audit, tests, docs.

**Controller management surface.** Server/global: the pinned CRS version shown
with an `as_of` date, plus Update (adopt a newer controller-distributed bundle and
reconcile) and Rollback — the preset/`as_of`/refresh pattern Trusted Proxies
already uses. Per host: enable, detection/blocking mode, and rule exceptions
(disable specific rule IDs or paths). Observability: matched rule IDs logged — but
beta has **no access-log or event viewer** (`security-hardening.md`), so a "recent
WAF events" view is effectively a prerequisite for detection mode to be usable.
All mutations admin-only and audited; config application status per server reuses
the existing surface.

**MVP boundary (first increment):** one pinned CRS applied globally, per-host
enable + detection-only/blocking toggle, and the WAF-events visibility this needs.
**Out of the MVP:** tunable paranoia level, per-host rule exclusions / false-
positive tuning UI, and an in-product CRS update workflow — each is a further
increment, and false-positive tuning is the perennial WAF support burden, not a
one-time build.

**Rough sizing (estimate):** MVP ≈ small-to-medium feature plus the ruleset
distribution mechanism. Full version with tuning and a rule-update workflow is
several times that and carries ongoing operational ownership.

## Document: Cloudflare and CrowdSec (external layers)

Neither is integrated into the controller. Both are documented as external layers
the operator stands up alongside PosternProxy — primarily in the home-lab guide —
with PosternProxy configured to work correctly behind them.

**Cloudflare.** The public-edge answer: WAF, bot protection, DDoS absorption and
origin hiding, none of which an on-host layer can provide. Document the
origin-lockdown pairing that already ships: set the server's Trusted Proxies to
the Cloudflare preset (recover the visitor IP via `CF-Connecting-IP`) and an
access list in **Connection source** mode allowing only Cloudflare ranges
(`access-list-ip-feeds.md`), so traffic cannot bypass the WAF by hitting the
origin directly. Carry the caveats from `security-hardening.md` (an IP allowlist
alone does not stop direct-origin bypass; prefer authenticated origin pull or a
Tunnel).

**CrowdSec — resolves [issue #7](https://github.com/PosternProxy/PosternProxy/issues/7),
documented not built.** CrowdSec is a daemon (agent + Local API + parsers +
scenarios) plus a bouncer; its value comes from the external hub. It belongs in
the same slot as the fail2ban the hardened installer already configures —
installed separately. Document the **firewall bouncer**
(`crowdsec-firewall-bouncer`, nftables/iptables), which enforces at the OS layer
with **no Caddy module and no change to generated config**, so it sits cleanly
outside reconciliation. Cover the issue-#7 remediation contract as operator
guidance: bounded/expiring decisions, an allowlist for known-good peers (e.g.
admin IP, CDN ranges), auditing via CrowdSec, a defined fail-open/closed choice
during a Local API outage, and threat-intel sharing left off (opt-in).
Prerequisite to call out: the bouncer consumes logs, and Caddy access logging is
**off by default** with no per-host UI in beta (`security-hardening.md`) —
document enabling a log source, or feeding it the existing auth/fail2ban signals.

**Deferred — native CrowdSec integration.** A CrowdSec **Caddy bouncer** could be
embedded like Coraza (add the module to the pinned build, emit a handler pointing
at a Local API), giving per-host enforcement inside reconciliation. It is
deferred: it still depends on the external engine, so it does not remove the
separate install, and the firewall-bouncer documentation covers the need at no
code cost. Revisit only if per-host, in-Caddy remediation is demanded. Owning the
CrowdSec detection daemon itself stays permanently out of scope.

### Optional — CrowdSec in the hardened installer

An opt-in installer flag can make the firewall-bouncer path turnkey without any
controller integration, since it is installer/OS-level and never touches the Caddy
config plane, reconciliation, or the agent — consistent with keeping CrowdSec
external. Scope it like the existing opt-in `--configure-firewall`:

- **Does:** install the CrowdSec engine + firewall bouncer and register the
  bouncer; accept flags/env to point the bouncer at an external/central LAPI (the
  enterprise case) instead of standing up a local engine. Off by default.
- **Leaves to the operator:** hub enrollment, scenario/collection selection, and
  central-LAPI topology — opinionated and deployment-specific.
- **Must document:** fail2ban coexistence (the installer already configures a
  fail2ban jail — one owner per signal) and the CDN caveat (do not firewall-ban
  when behind a CDN; it would ban the edge, not the attacker).
- **Cost:** the installer takes on CrowdSec package/repo version drift as a support
  surface, so keep the flag minimal and off by default.

This is a small, self-contained code addition, independent of the Coraza build;
it can land with, before, or after the documentation.

## Scope and boundary

**Build:** Coraza as a pinned in-process Caddy module, with a per-host
security-layer model that reconciles across servers, and the CRS ruleset
distribution that feeds it.

**Document (no code):** Cloudflare as the public-edge WAF with origin lockdown,
and CrowdSec as an externally-installed layer (firewall bouncer), both in the
home-lab guide.

**Optional (small code):** an opt-in installer flag that installs the CrowdSec
firewall bouncer — OS-level, not controller integration. See the installer
subsection above.

Out of scope: native CrowdSec controller integration (deferred); volumetric DoS
absorption and origin IP hiding (architectural non-goals — on-host layers cannot
provide them); owning the CrowdSec detection daemon; any advanced-config escape
hatch as the delivery mechanism; and licensing-model changes.

## Plan

1. **Document the external layers first (no code).** Add the Cloudflare and
   CrowdSec (firewall-bouncer) instructions to the home-lab guide. Both work
   today; this covers the no-CDN and public-edge cases immediately and carries no
   build risk.
2. **Build Coraza (native).** The request-inspection WAF is the one capability a
   CDN edge provides that nothing else here does, and the one layer that is a
   Caddy module. Gate it behind the ruleset-distribution decision; ship the MVP
   (global CRS, per-host enable + detect/block, WAF-events visibility) before
   tuning features.

Native CrowdSec integration is not on this plan; it is deferred per the lead
decision.

## Acceptance criteria

### Documentation (Cloudflare + CrowdSec)

1. The home-lab guide shows a reader how to place PosternProxy behind Cloudflare
   with origin lockdown (trusted-proxy Cloudflare preset + a Connection-source
   access list allowing only Cloudflare ranges) and states the direct-origin-
   bypass caveat from `security-hardening.md`.
2. The guide shows how to install and configure the CrowdSec firewall bouncer
   alongside PosternProxy, including the log-source prerequisite, an allowlist,
   and the fail-open/closed choice, with threat-intel sharing left off.
3. Guidance stays model- and infra-neutral (`example.com`, RFC 5737 ranges) and
   cross-links `README.md` and `security-hardening.md` so it stays consistent.

### Coraza build (per increment)

4. The Coraza module is added to the pinned build contract in all consumers and
   the artifact verifier enforces its presence and version; `go run ./scripts/check`
   fails if it is absent or wrong.
5. The per-host WAF setting is a first-class model field that survives
   reconciliation (a reapply does not drop it) and pushes to agents; the disabled
   default produces byte-identical generated config to today.
6. Blocking mode rejects a representative CRS-covered probe (e.g. a path-traversal
   or SQLi signature) against a test upstream and passes a benign request;
   detection-only mode logs the matched rule IDs without blocking; disabling a
   host cleanly removes the handler with no residual config.
7. All mutating settings are admin-only and audited (actor, IP, before/after).
   `go run ./scripts/check` and `npm run test:e2e` pass.

## Implementation guide (Coraza)

Written so an implementer unfamiliar with the codebase can build the Coraza
feature. Read `AGENTS.md` first; it governs everything below.

### Ground rules (non-negotiable)

- Work on a branch off `master`; never commit to `master`. Prepare the branch and
  a draft PR description — a human opens every PR; agents do not.
- Keep this and any spec model-neutral: address "the implementer", name no AI
  model, and keep real infrastructure identifiers out (use `example.com`, RFC 5737
  ranges like `192.0.2.0/24`).
- Before claiming any phase done, run `go run ./scripts/check`. Separately run
  `npm run test:e2e` from `frontend/` — the browser suite is not in
  `scripts/check`.
- The per-host WAF layer is generated Caddy config: its default (disabled) must
  produce byte-identical config to today, asserted by an `internal/caddy` build
  test.
- The build-contract change must land in `internal/caddybuild/build.sh`,
  `scripts/build.ps1`, `internal/caddybuild/verify.go`, `version.go`, and the
  fixtures/tests together (ADR 0006), or the build/install gate fails.

### Reference points in the code

- `internal/caddybuild/build.sh` — the pinned build contract; `verify_caddy()` and
  `build_caddy()` show exactly how a module is pinned and checked. Mirror the
  `--with`/required-module pattern for Coraza.
- `internal/caddy/routes.go` — `BuildProxyHostRoute` assembles the per-host
  handler chain; `buildRateLimitHandler` is the template for the WAF handler
  inserted before the subroute.
- `internal/caddy/types.go` — `Handler` and matcher types to extend for the WAF
  handler's JSON shape.
- `internal/caddy/config.go` — how per-server state is threaded into generation
  and reconciled.
- `internal/database/migrations/` — numbered `NNN_*.sql`; SQLite
  `ALTER TABLE ADD COLUMN` needs a default.
- `internal/api/handlers/` + `internal/api/route_auth_test.go` — route wiring and
  the mandatory auth-class declaration for any new endpoint (e.g. rule
  management). A per-host toggle on the existing proxy-host update needs no new
  route.
- The home-lab guide under `docs/content/` — the home for the Cloudflare and
  CrowdSec (firewall-bouncer) instructions; this is documentation, not controller
  code.

### Definition of done (Coraza, per increment)

Acceptance criteria for that increment met; `go run ./scripts/check` and
`npm run test:e2e` green; `CHANGELOG.md` Unreleased updated for user-facing
changes; an ADR recorded for the build-contract extension and the per-host
security model; branch pushed with a draft PR description for a human to open.

## Evidence limits

Self-hosted filtering shifts the cost onto the operator: CRS false-positive tuning
is continuous, and a mis-scoped blocking rule can deny legitimate traffic, so
detection-only-first and clear logging are load-bearing. Neither on-host layer
changes the volumetric-DoS or origin-hiding non-goals — a deployment that needs
those still needs an off-host edge such as Cloudflare. The capability table
reflects the tools as of this writing; re-verify CRS coverage and CrowdSec
behaviour against the pinned/current versions before relying on specifics.
