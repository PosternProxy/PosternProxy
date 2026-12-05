# Third-party WAF integration: Coraza and CrowdSec

- **Status:** Proposed (scoping only). No code. Captures effort and capability
  analysis so the owner can decide whether, and in what order, to build native
  support for the third-party threat-filtering layers the project already
  endorses.
- **Size/zone:** large, security-sensitive. Touches the pinned Caddy build
  contract (ADR 0006), generated Caddy config, per-host schema, the multi-server
  reconciliation path (ADR 0008), and the hardened installer. Requires extra
  review.
- **Requested by:** the owner — the feature map lists bringing WAF-class
  functionality to PosternProxy via third parties, so the proxy is useful for
  internet-facing deployments without forcing a CDN dependency.
- **Decisions:** candidate ADRs for (1) extending the pinned Caddy build with a
  request-filtering module, and (2) how a per-host security layer is modelled,
  distributed to agents, and reconciled. No licensing changes; keep the
  dual-licensing and outbound-only-agent constraints intact.
- **Tracking:** this spec scopes two open feature issues together, since they
  share the build-contract and per-host-reconciliation design:
  [issue #6 — Optional WAF, Coraza + OWASP CRS](https://github.com/PosternProxy/PosternProxy/issues/6)
  (Option A below) and
  [issue #7 — Optional CrowdSec remediation](https://github.com/PosternProxy/PosternProxy/issues/7)
  (Option B). Closely related:
  [issue #5 — per-host rate-limit / timeout policy presets](https://github.com/PosternProxy/PosternProxy/issues/5),
  which adds per-host security knobs through the same proxy-host model and UI
  surface and should reuse whatever per-host "security policy" shape this work
  establishes.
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
itself**, self-hosted, with no visitor traffic leaving the host. This spec scopes
what each provides, what it cannot provide, and the realistic cost of native
integration, so the build order is chosen with eyes open.

## What each layer is (and is not)

The two are complementary, not interchangeable, and neither replaces a CDN edge.

| Capability | Coraza (OWASP CRS) | CrowdSec | CDN edge (reference) |
|---|---|---|---|
| App-layer request inspection (SQLi, XSS, path traversal, LFI/RFI) | Yes — the CRS ruleset | No | Yes |
| IP reputation / crowd-sourced blocklists | No | Yes | Yes |
| Behavioural detection (brute force, scraping, credential stuffing) | No (per-request only) | Yes (stateful scenarios over logs) | Yes |
| Volumetric DoS (L3/L4) absorption | **No** — runs on the host being protected | **No** — can ban peers, packets still arrive | Yes (absorbed off-host) |
| Origin IP hiding | **No** | **No** | Yes |
| Fully self-hosted, no visitor traffic leaving the host | Yes | Engine yes; blocklist is community (sharing is opt-in) | No |

The decisive limit: **Coraza and CrowdSec run on the host they protect, so they
cannot absorb volumetric floods or hide the origin.** The flood or scan still
reaches the box; these layers only decide to drop it sooner. Volumetric DoS and
origin hiding stay out of scope exactly as the hardening doc already states.
Together, Coraza + CrowdSec cover roughly what a CDN's *WAF feature* does
(signature filtering plus IP-reputation and behavioural blocking), self-hosted —
which is the value for the no-CDN and defence-in-depth cases.

## The central constraint: pinned build + reconciliation

Two existing architecture decisions shape every option below, and are the reason
"just add the module" is not the real work:

1. **Pinned Caddy build (ADR 0006).** Caddy is built with xcaddy from a single
   pinned contract (`internal/caddybuild/build.sh`, `scripts/build.ps1`), and
   every artifact is verified against the pinned module IDs and versions
   (`internal/caddybuild/verify.go`) before install. A stock third-party Caddy
   binary will not pass verification. Any in-process module (Coraza, or the
   CrowdSec Caddy bouncer) must be added to the pinned contract in every
   consumer — the same path NTLM took (ADR 0013).
2. **Config reconciliation (ADR 0008).** The controller generates Caddy config
   and reconciles desired vs applied state across servers. A hand-edited
   Caddyfile is overwritten on the next apply. So any per-host security setting
   must be a first-class model field that flows through generation, the API, the
   UI, audit, and the agent push — not an advanced-config escape hatch.

The Caddy wiring itself is small. The per-host handler chain in
`internal/caddy/routes.go` (`BuildProxyHostRoute`) is already an ordered list of
handlers — rate-limit, headers, subroute. A request-inspection handler is one
more entry inserted before the subroute, mirroring `buildRateLimitHandler`. That
is roughly 10% of the work; the other 90% is the product surface and, for Coraza,
ruleset distribution.

## Option A — Coraza (in-process request WAF)

Tracks [issue #6](https://github.com/PosternProxy/PosternProxy/issues/6). Adds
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
and it is the main risk and cost in this option. Decide: embed a pinned CRS in
the controller and distribute it like config, versioned with `as_of`-style
provenance.

**Config / model / API / UI.** A `buildCorazaHandler(h)` in `routes.go` inserted
before the subroute; a `Handler`/type addition in `internal/caddy/types.go`.
Per-host fields: enable, and mode (detection-only vs blocking) at minimum.
Standard surface each field multiplies into — model + migration, API
(create/update already admin; no new route needed for a per-host toggle, so no
`route_auth_test.go` change unless a rule-management endpoint is added),
validation, generation, reconciliation, Vue control on the host's Security/SSL
tab, audit, tests, docs.

**MVP boundary (recommended first increment):** one pinned CRS applied globally,
per-host enable + detection-only/blocking toggle. **Out of the MVP:** tunable
paranoia level, per-host rule exclusions / false-positive tuning UI, and an
in-product CRS update workflow — each is a further increment, and false-positive
tuning is the perennial WAF support burden, not a one-time build.

**Rough sizing (estimate):** MVP ≈ small-to-medium feature plus the ruleset
distribution mechanism. Full version with tuning and a rule-update workflow is
several times that and carries ongoing operational ownership.

## Option B — CrowdSec (IP reputation + behavioural)

Tracks [issue #7](https://github.com/PosternProxy/PosternProxy/issues/7). CrowdSec
has two independent halves with very different scope. **Enforcement** is in scope;
**detection** should integrate with an external engine, not be owned. The issue
sets the remediation contract, which applies to whichever bouncer is chosen:
**bounded decisions that expire** (no permanent silent bans), an **allowlist** to
protect known-good peers, **audit** of remediation actions, **fail-safe
behaviour** when the CrowdSec Local API is unreachable (define and test whether a
bouncer fails open or closed during an outage), and **threat-intelligence sharing
off by default** (opt-in only).

**B1 — Enforcement, firewall bouncer (lowest cost, no Caddy change).**
`crowdsec-firewall-bouncer` is an OS service that bans peers at nftables/iptables.
It needs no Caddy module and no change to generated config, so it sidesteps both
the pinned-build and reconciliation constraints entirely. Natural home: the
hardened SSH installer that already configures fail2ban, sysctl, and unattended
upgrades. Work is provisioning/installer + a status surface + docs.
Prerequisite: it consumes logs; Caddy access logging is **off by default** and
has no per-host UI in beta (`security-hardening.md`), so either enable a log
source or feed it the existing auth/fail2ban signals. **This is the one path that
is installable manually today and should be documented first.**

**B2 — Enforcement, Caddy bouncer (in-process).** Same build-contract path as
Coraza (add the module, verify it) plus a handler pointing at a Local API URL and
key, with per-host/global enable. Lighter than Coraza (no ruleset to ship) but
carries the full pinned-build + reconciliation + model/API/UI/audit/test surface.

**B3 — Detection engine (out of scope to own).** The CrowdSec agent + Local API +
parsers + scenarios is a full daemon with its own lifecycle. Owning it is a large
new subsystem and permanent operational responsibility. Scope CrowdSec
integration to configuring a bouncer against an operator-supplied external engine;
do not take ownership of the detection daemon in this work.

## Scope and boundary

In scope to design: adding a request-inspection module to the pinned build
(Coraza), a per-host security-layer model that reconciles across servers, the
firewall-bouncer installer path (CrowdSec B1), and a bouncer that targets an
external CrowdSec engine (B2).

Out of scope: volumetric DoS absorption and origin IP hiding (architectural
non-goals — these layers run on the protected host); owning the CrowdSec
detection daemon (B3); any advanced-config escape hatch as the delivery
mechanism; and licensing-model changes.

## Recommended build order

1. **Docs + firewall bouncer (B1) first.** Document the manual CrowdSec
   firewall-bouncer setup in the home-lab guide; it works today with no code. This
   delivers IP-reputation and behavioural blocking for the no-CDN case at the
   lowest cost and informs demand before committing to in-process modules.
2. **Coraza MVP (A).** The request-inspection WAF is the capability a CDN edge
   provides that nothing else here does; it is the highest-value native addition.
   Gate it behind the ruleset-distribution decision.
3. **CrowdSec Caddy bouncer (B2)** only if in-process enforcement is wanted over
   the firewall bouncer.

## Acceptance criteria (per increment, when built)

1. Any new in-process module is added to the pinned build contract in all
   consumers and the artifact verifier enforces its presence and version;
   `go run ./scripts/check` fails if it is absent or wrong.
2. A per-host security setting is a first-class model field that survives
   reconciliation (a reapply does not drop it) and pushes to agents; `client`/
   disabled defaults produce byte-identical generated config to today.
3. Coraza (issue #6): blocking mode rejects a representative CRS-covered probe
   (e.g. a path-traversal or SQLi signature) against a test upstream and passes a
   benign request; detection-only mode logs the matched rule IDs without
   blocking; disabling a host cleanly removes the handler (rollback) with no
   residual config.
4. CrowdSec (issue #7): the firewall bouncer, once configured, bans a flagged
   peer at the host firewall without any Caddy config change, is installed and
   verified by the hardened installer path, honours an allowlist, expires a ban
   on schedule, and its behaviour when the Local API is unreachable is defined
   and tested; threat-intel sharing defaults to off.
5. All mutating settings are admin-only and audited (actor, IP, before/after).
   `go run ./scripts/check` and `npm run test:e2e` pass.

## Implementation guide

Written so an implementer unfamiliar with the codebase can build this. Read
`AGENTS.md` first; it governs everything below.

### Ground rules (non-negotiable)

- Work on a branch off `master`; never commit to `master`. Prepare the branch and
  a draft PR description — a human opens every PR; agents do not.
- Keep this and any spec model-neutral: address "the implementer", name no AI
  model, and keep real infrastructure identifiers out (use `example.com`, RFC 5737
  ranges like `192.0.2.0/24`).
- Before claiming any phase done, run `go run ./scripts/check`. Separately run
  `npm run test:e2e` from `frontend/` — the browser suite is not in
  `scripts/check`.
- A per-host security layer is generated Caddy config: its default (disabled) must
  produce byte-identical config to today, asserted by an `internal/caddy` build
  test.
- Any build-contract change must land in `internal/caddybuild/build.sh`,
  `scripts/build.ps1`, `internal/caddybuild/verify.go`, `version.go`, and the
  fixtures/tests together (ADR 0006), or the build/install gate fails.

### Reference points in the code

- `internal/caddybuild/build.sh` — the pinned build contract; `verify_caddy()`
  and `build_caddy()` show exactly how a module is pinned and checked. Mirror the
  `--with`/required-module pattern for a new module.
- `internal/caddy/routes.go` — `BuildProxyHostRoute` assembles the per-host
  handler chain; `buildRateLimitHandler` is the template for a new per-host
  handler inserted before the subroute.
- `internal/caddy/types.go` — `Handler` and matcher types to extend for the new
  handler's JSON shape.
- `internal/caddy/config.go` — how per-server state is threaded into generation
  and reconciled.
- `internal/database/migrations/` — numbered `NNN_*.sql`; SQLite
  `ALTER TABLE ADD COLUMN` needs a default.
- `internal/api/handlers/` + `internal/api/route_auth_test.go` — route wiring and
  the mandatory auth-class declaration for any new endpoint (e.g. rule
  management). A per-host toggle on the existing proxy-host update needs no new
  route.
- Installer/provisioning (the hardened SSH installer that configures fail2ban and
  sysctl) — the home for the CrowdSec firewall bouncer (B1).

### Definition of done (per increment)

Acceptance criteria for that increment met; `go run ./scripts/check` and
`npm run test:e2e` green; `CHANGELOG.md` Unreleased updated for user-facing
changes; an ADR recorded for the build-contract extension and the per-host
security model; branch pushed with a draft PR description for a human to open.

## Evidence limits

Self-hosted filtering shifts the cost onto the operator: CRS false-positive
tuning is continuous, and a mis-scoped blocking rule can deny legitimate traffic,
so detection-only-first and clear logging are load-bearing. Neither layer changes
the volumetric-DoS or origin-hiding non-goals — a deployment that needs those
still needs an off-host edge. The capability table reflects the two tools as of
this writing; re-verify CRS coverage and CrowdSec scenario behaviour against the
pinned versions before relying on specifics.
