# Evidence: ADR 0016 — Coraza WAF module and ruleset distribution

- **ADR:** [../adr/0016-coraza-waf-module.md](../adr/0016-coraza-waf-module.md)
- **Spec:** [../specs/coraza-waf-mvp.md](../specs/coraza-waf-mvp.md)

## 2026-12-05: decision recorded, no implementation yet

- **Status of the ADR:** Proposed. Nothing is built. This record exists so the
  ADR's evidence link resolves and to hold results when the MVP lands.
- **Pending:** the Coraza MVP in [../specs/coraza-waf-mvp.md](../specs/coraza-waf-mvp.md).
  When implemented, record here: the pinned `coraza-caddy` and CRS versions; the
  artifact-verifier output proving the module and version are present;
  `go run ./scripts/check` and `npm run test:e2e` results; the byte-identical
  generated-config test for the disabled default; and a blocking-mode probe (for
  example a path-traversal signature) rejected while a benign request is allowed.

## 2026-12-05: MVP exercised

- **ADR status:** Accepted. The owner accepted this record in the implementation
  request ("accept ADR 16"). The decision text is unchanged.
- **Spec:** [../specs/coraza-waf-mvp.md](../specs/coraza-waf-mvp.md).
- **Pins confirmed from coraza-caddy v2.6.2:** module
  `github.com/corazawaf/coraza-caddy/v2` `v2.6.2` (`http.handlers.waf`), engine
  `github.com/corazawaf/coraza/v3` `v3.8.1`, ruleset
  `github.com/corazawaf/coraza-coreruleset/v4` `v4.25.0`. The handler field is
  `directives`. `include` is deprecated and was not used. `load_owasp_crs` was
  not used.
- **Build:** xcaddy v0.4.6 with `GOTOOLCHAIN=go1.26.11` produced a native
  Windows Caddy from the updated contract. `caddy version` reported `v2.11.9`.
  `caddy list-modules --versions` included `http.handlers.waf v2.6.2`. The
  module download selected coraza v3.8.1 and coraza-coreruleset v4.25.0.
- **Verifier and probe:** `POSTERNPROXY_TEST_CADDY` pointed at that binary.
  `go test -tags integration -count=1 -timeout 120s -run TestPinnedCaddyWAF ./internal/caddy/`
  passed (`ok`, 0.894s). The test calls `caddybuild.VerifyArtifact` (pinned
  modules, no replace directives, pinned Go toolchain, security replacements)
  and then loads the vendored ruleset. Blocking mode returned 200 for `/` and
  403 for `/?id=1' OR '1'='1`. Detection mode returned 200 for both. After
  Caddy exited, its JSON log contained `id \"942100\"` for both modes.
  An earlier run of the same test, before the assertion accepted JSON
  escaping, printed the log: blocking recorded rule 942100 and denied on rule
  949110 (inbound anomaly score 5) with `WAF rule violation detected`;
  detection recorded 942100 as a warning and did not emit that interruption
  line. That run failed only the unescaped log-string check. The status
  checks in it had already passed. `scripts/check` does not run the
  `integration` tag, so this probe is separate from the gate below.
- **Disabled default:** `TestDisabledWAFLeavesRouteUnchanged` passed inside
  `go run ./scripts/check` (package `internal/caddy`). A zero-value host and an
  explicit disabled host marshal the same route, with no `waf` handler.
- **Gate:** `go run ./scripts/check` on this tree finished with `All checks passed in 54s.`
  Go tests: 301 tests, 296 passed, 0 failed, 5 skipped. `govulncheck` reported
  no vulnerabilities. `gitleaks` reported no leaks. Frontend type-check, lint,
  and build passed. `npm audit` reported one low-severity `minimatch` advisory,
  which is below the moderate failure threshold.
- **Browser:** from `frontend/`, `npm run test:e2e` finished `28 passed (48.1s)`.
  That includes `WAF mode persists through the proxy host form` (create with
  blocking, reopen, switch to detection, both confirmed through the API).
  Playwright drove Chromium. There was no separate manual browser session.
- **Not exercised:** `journalctl -u caddy` on a systemd host; a remote agent
  receiving the ruleset over the WebSocket (the write and prefix-rewrite tests
  are in-process); NTLM combined with the WAF against IIS; paranoia levels,
  per-host exclusions, and an in-product ruleset update (out of the MVP).
  The dual-license model is unchanged: the WAF is part of the open edition and
  has no commercial gate.
