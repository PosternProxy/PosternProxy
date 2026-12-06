# 0016. Coraza is a pinned in-process WAF module with its CRS ruleset distributed as versioned config

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** Michael (owner)
- **Topics:** build, supply-chain, data-plane, security
- **Extends:** [0006](0006-pinned-caddy-build.md) (adds a module to the pinned
  contract); builds on [0008](0008-config-reconciliation.md) (the ruleset travels
  the config path) and reuses the distribution pattern of
  [0009](0009-certificate-isolation.md)

## Context

PosternProxy ships no WAF. Of the third parties the project endorses, Coraza (the
OWASP Core Rule Set engine) is a Caddy module — it runs in-process, per request,
in the data plane PosternProxy already generates and reconciles — so it is built
in, while CrowdSec and Cloudflare stay external (see
[../specs/third-party-waf.md](../specs/third-party-waf.md)).

Adding the module itself is the well-trodden ADR 0006 path. The open question this
record settles is the **ruleset**: Coraza enforces nothing without the CRS rule
files plus a base config, and those files must reach every managed server, match
the running Caddy/agent version, and be referenced by the generated Caddy config.
A hand-edited ruleset on each host would break reconciliation (ADR 0008) and
drift; a per-host runtime fetch would add an outbound dependency and a
supply-chain / SSRF surface and let servers diverge.

## Decision

1. Add `coraza-caddy` (the `http.handlers.waf` module) to the pinned Caddy build
   contract in every consumer (`build.sh`, `build.ps1`, `verify.go`, `version.go`,
   fixtures), exactly as ADR 0006 requires. The CRS version is pinned alongside it.
2. **The CRS ruleset and base config are pinned and embedded in the controller**
   (Go `embed`), versioned with the controller release.
3. **The controller distributes the ruleset to each managed server over the
   existing config-application path** — the same mechanism that already writes
   per-server certificate runtime files (ADR 0009) — to a known, Caddy-readable
   path. The generated `waf` handler references those files. No managed server
   fetches rules from the internet.
4. Per-host WAF state is a first-class model field (enable; detection vs blocking)
   that flows through generation, API, UI, audit and the agent push (ADR 0008).
   Default off; when enabled, detection mode first, with matched rule IDs logged.
5. Ruleset updates ship as a new controller version. A later
   controller-distributed bundle with an as-of date may supersede this without
   changing the principle. Rules are never edited per host.

## Consequences

- Easier: every server runs one known, verifiable ruleset version; it works
  offline; there is no new fetch or SSRF surface; the WAF config reconciles like
  everything else.
- Harder: ruleset updates ride controller releases until a bundle-distribution
  mechanism is added; the controller binary grows by the embedded CRS; the agent
  gains a managed ruleset path on each server (mirroring certificates).
- Now a rule, with its check: the Coraza module and CRS version are enforced by
  the artifact verifier (ADR 0006); the per-host WAF default (disabled) must
  produce byte-identical generated config to today, asserted by an `internal/caddy`
  build test.
- Out of scope here: tunable paranoia, per-host rule exclusions, and an in-product
  ruleset-update workflow — later increments, tracked in
  [../specs/coraza-waf-mvp.md](../specs/coraza-waf-mvp.md).

## Evidence

[../evidence/0016-coraza-waf-module.md](../evidence/0016-coraza-waf-module.md)
