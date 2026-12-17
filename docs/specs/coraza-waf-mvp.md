# Coraza WAF MVP — executable recipe

- **Status:** Implemented. Decision recorded in
  [../adr/0016-coraza-waf-module.md](../adr/0016-coraza-waf-module.md) (Accepted by
  the owner on 2026-12-05); context and the full option analysis in
  [third-party-waf.md](third-party-waf.md). The two confirm-first unknowns are
  closed in the next section.
- **Size/zone:** medium-to-large, security- and supply-chain-sensitive. Extends the
  pinned Caddy build (ADR 0006) and adds generated Caddy config reconciled across
  servers (ADR 0008). Requires human review; a human opens the PR.
- **Tracking:** [issue #6](https://github.com/PosternProxy/PosternProxy/issues/6).
- **Scope of this recipe:** the MVP only — add the module, distribute one pinned
  CRS, a per-host enable with a detection/blocking mode, matched rule IDs logged.
  **Not** in the MVP: tunable paranoia, per-host rule exclusions, an in-product
  ruleset-update workflow.

This recipe is written so a capable coding agent can execute it mechanically
against the check gate. Read `AGENTS.md` first. Work on a branch off `master`;
never commit to `master`; prepare a draft PR description — a human opens the PR.
Keep everything model- and infra-neutral (`example.com`, RFC 5737 ranges). After
each phase, `go run ./scripts/check` must pass; the browser suite
(`npm run test:e2e` from `frontend/`) is separate and must pass before done.

## Confirm first (two unknowns the implementer must pin)

1. **The `coraza-caddy` module path and version.** README names
   `corazawaf/coraza-caddy`; pin an exact version and the Caddy module ID (expected
   `http.handlers.waf`). Everything below assumes that module ID.
2. **The handler's JSON schema.** Confirm the exact keys the pinned version accepts
   (expected some of: `directives`, `include`, `load_owasp_crs`). The config
   emitted in Phase 4 must match the pinned module, not this recipe's guess.

Pin both in the build contract and a fixture before writing generation code.

## Pinned during implementation

Confirmed from coraza-caddy v2.6.2 source, not from the guesses above:

- Module path `github.com/corazawaf/coraza-caddy/v2` at `v2.6.2`. Caddy module ID
  `http.handlers.waf`. The handler JSON field is `directives`. The module's
  `include` field is deprecated. `load_owasp_crs` is not used: it would load the
  module's own embedded CRS and skip the ruleset this recipe distributes.
- Companion pins, required by that module and checked by the artifact verifier:
  `github.com/corazawaf/coraza/v3` `v3.8.1` and
  `github.com/corazawaf/coraza-coreruleset/v4` `v4.25.0`. The recommended base
  config from coraza v3.8.1 is vendored as `coraza.conf`.
- The engine file is Included last. `detection.conf` sets `SecAuditEngine Off`
  and `SecRuleEngine DetectionOnly`. `blocking.conf` sets `SecAuditEngine Off`
  and `SecRuleEngine On`. Audit logging stays off so the recommended audit log
  is not opened; matched rule IDs still reach Caddy's logger through the
  module's error callback (`journalctl -u caddy`).
- The generated directives set the CRS allowed methods (rule 900200) to
  `GET HEAD POST OPTIONS PUT PATCH DELETE`, between the setup file and the
  rules. The CRS default refuses REST edits and deletes, including the
  management UI's own. The setting is inline so the change alters the config
  JSON; Caddy does not reload for a change confined to an included file. The
  vendored files stay as upstream ships them.
- The ruleset is written to `{certificate runtime}/coraza`. Remote config bakes
  `/run/posternproxy-agent-certs/coraza`; the agent rewrites that prefix when
  its runtime directory differs. WAF plus TLS passthrough is rejected. A
  disabled host adds no handler.

## Phase 1 — add Coraza to the pinned build (ADR 0006)

Mirror how NTLM (ADR 0013) was added. Change all consumers together or the
build/install gate fails:

- `internal/caddybuild/build.sh`: add `CADDY_CORAZA_VERSION=<pin>` and a
  `--with github.com/corazawaf/coraza-caddy/...@$CADDY_CORAZA_VERSION` line in
  `build_caddy()`; add the module to the `verify_caddy()` required-module loop
  (e.g. `"http.handlers.waf $CADDY_CORAZA_VERSION"`).
- `scripts/build.ps1`: the same pin and `--with`, and the same verify entry.
- `internal/caddybuild/verify.go`: add the module ID + version to the verified set.
- `internal/caddybuild/version.go` and the build fixtures/tests
  (`build_test.go`): update expected module lists.

**Done when:** a freshly built Caddy lists the `waf` module at the pinned version
and the verifier passes; `go run ./scripts/check -go` is green.

## Phase 2 — embed and distribute the CRS ruleset (the new plumbing)

This is the one genuinely new mechanism; mirror certificate distribution
(ADR 0009), which already ships per-server runtime files from the controller.

- Vendor a pinned CRS + a base config (`coraza.conf` + the CRS rule set) into the
  repo and embed it in the controller with Go `embed`. Record the CRS version next
  to the module pin.
- In config application (`internal/caddy/config.go` and the server-sync path —
  see `internal/services/caddy_sync.go`), write the embedded ruleset to a known,
  Caddy-readable path on each managed server (mirror the certificate runtime-file
  write: controller-owned content, narrow permissions). The path is stable and not
  operator-edited.
- Provide the detection and blocking base configs (CRS with
  `SecRuleEngine DetectionOnly` vs `SecRuleEngine On`) so the per-host mode selects
  which engine directive is in force.

**Done when:** applying config to a server lays down the ruleset files at the known
path, versioned with the controller; reapply is idempotent.

## Phase 3 — per-host model + migration

- `internal/models/proxy_host.go`: add `WAFEnabled bool` and `WAFMode string`
  (`detection` default, or `blocking`), mirroring `NTLMEnabled` / `RateLimitEnabled`.
- Migration `internal/database/migrations/009_proxy_host_waf.sql` (next number
  after `008`):
  ```sql
  ALTER TABLE proxy_hosts ADD COLUMN waf_enabled INTEGER NOT NULL DEFAULT 0;
  ALTER TABLE proxy_hosts ADD COLUMN waf_mode TEXT NOT NULL DEFAULT 'detection';
  ```
  Migrations are forward-only and run in filename order (ADR 0003); a column needs
  a default under SQLite.
- Validate `waf_mode` ∈ {`detection`,`blocking`} in the proxy-host service.

**Done when:** a host round-trips the two fields through the model and DB.

## Phase 4 — generate the WAF handler

In `internal/caddy/routes.go`, add `buildCorazaHandler(h)` mirroring
`buildRateLimitHandler`, and insert it into the `BuildProxyHostRoute` handler chain
**before the subroute** (after headers), so inspection runs ahead of the
reverse_proxy:

```go
// in BuildProxyHostRoute, after the custom-headers handler:
if h.WAFEnabled {
    handlers = append(handlers, buildCorazaHandler(h))
}
// then: handlers = append(handlers, subroute)
```

Add the handler's fields to the `Handler` struct in `internal/caddy/types.go`
(only once the Phase-0 schema is confirmed), e.g. `Directives`/`Include`/
`LoadOWASPCRS` with the module's real JSON keys. `buildCorazaHandler` sets
`Handler: "waf"`, points `include` at the Phase-2 ruleset path, and selects the
detection vs blocking base per `h.WAFMode`.

**Done when:** a host with `WAFEnabled=false` produces **byte-identical** config to
today (assert it), and an enabled host emits a `waf` handler before the subroute
with the correct mode.

## Phase 5 — API

The per-host toggle rides the existing admin proxy-host create/update handlers
(`internal/api/handlers/`), so **no new route and no `route_auth_test.go` change**
unless you add a rule-management endpoint (out of MVP). Accept and return
`waf_enabled` and `waf_mode`; the mutation is already admin-only and audited
(actor, IP, before/after) — confirm the audit before/after captures the new fields.

## Phase 6 — frontend

`frontend/src/views/` proxy-host form (the Security/SSL tab) + its API type: add an
Enable WAF toggle and a Detection / Blocking mode selector, with a one-line note
that detection logs without blocking. Strong typing, Composition API, reuse
existing form patterns (mirror the rate-limit control).

## Phase 7 — observability (MVP-critical)

Detection mode is useless with nowhere to read hits, and the beta has no
access-log/event viewer. For the MVP, at minimum ensure matched rule IDs are
logged by Caddy where an operator can retrieve them, and document how. A controller
"recent WAF events" view is a fast-follow, not MVP code, but the logging path must
exist. That view is specified in [waf-security-log.md](waf-security-log.md).

## Phase 8 — tests

- `internal/caddy` build test: `WAFEnabled=false` → byte-identical config;
  `WAFEnabled=true` → `waf` handler present, correct position and mode.
- `internal/caddybuild` test: the `waf` module at the pinned version is required
  and verified.
- An acceptance test (behind the existing Caddy integration tag if needed):
  blocking mode rejects a representative CRS-covered probe (e.g. a path-traversal
  or SQLi signature) against a test upstream; a benign request passes;
  detection-only mode logs the rule IDs without blocking.
- Model/service unit tests for `waf_mode` validation and round-trip.
- An e2e covering the toggle persisting.

## Definition of done

All phases met; `go run ./scripts/check` and `npm run test:e2e` green;
`CHANGELOG.md` Unreleased updated (user-facing: per-host WAF); the home-lab guide's
"native WAF planned" note updated to point at the shipped feature; ADR 0016 and
this spec referenced; evidence appended to
[../evidence/0016-coraza-waf-module.md](../evidence/0016-coraza-waf-module.md) with
the command results and the blocking-probe outcome; branch pushed with a draft PR
description for a human to open.

## Review focus (for the human before merge)

Security- and supply-chain-sensitive: confirm the pinned module/CRS versions and
the verifier entry; that the ruleset is distributed, not fetched at runtime; that
the disabled default changes no generated config; and that nothing here weakens the
multi-server or dual-licensing model. These are the parts an agent is most likely
to get subtly wrong.
