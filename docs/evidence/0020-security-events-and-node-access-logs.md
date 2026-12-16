# Evidence: ADR 0020 — security events and node access logs

- **ADR:** [../adr/0020-security-events-and-node-access-logs.md](../adr/0020-security-events-and-node-access-logs.md)
- **Spec:** [../specs/security-events-and-access-logs.md](../specs/security-events-and-access-logs.md)
- **Plan:** [../specs/security-events-slice-1-plan.md](../specs/security-events-slice-1-plan.md)

## 2026-12-12: slice 1 built (security event pipeline and page)

- **ADR status:** Validated. The owner chose to build slice 1 as evidence before
  accepting or revising the record. The decision text is unchanged.
- **Scope exercised:** decisions 1, 3, 4, 5 and 6 for security events. Access
  logs (slice 2) and add-to-access-list (slice 3) are not built.
- **Base revision:** `ed77645` plus uncommitted working-tree changes on
  `feature/security-events-and-access-logs`. Not deployed.
- **Tests:** acceptance tests were written in a separate context from the spec
  before implementation and seen to fail on missing planned interfaces or the
  missing page. One browser test had self-contradictory fixture data (its own
  domain and server names contained the word it asserted was absent); its
  author renamed the data, leaving the criterion unchanged.

### Refusal logging on the pinned Caddy (decision 3)

- `go test -tags integration -count=1 ./internal/caddy/` with
  `POSTERNPROXY_TEST_CADDY` set to the pinned build: `ok`.
  - `TestPinnedCaddySecurityLog` (hand-written config) and
    `TestPinnedCaddyGeneratedSecurityLog` (the real generator): an access-list
    refusal and a rate-limit rejection each produce one `http.log.error` record
    with distinguishable messages and the trusted `client_ip`; an upstream 403
    produces none; the client receives an empty 403.
  - An access-list refusal stays an empty 403 on a host with a custom 403 error
    page.
- No custom Caddy module was needed: Caddy's `error` handler with a fixed
  message carries the access-list id.

### Pipeline, parity and validation (decisions 1, 4, 5, 6)

- Controller and edge produce identical events from identical log lines
  (`TestControllerSecurityLogUsesTheAgentPath`), and the generated security
  sink differs only in file path (`TestSecuritySinkParityBetweenControllerAndEdge`).
- The hub attributes reports to the authenticated server and truncates batches
  to 100; foreign hosts are dropped (`internal/agent`, `internal/services`).
- Validation, redaction, retention, cursor paging: `internal/secevent`,
  `internal/services/security_events_test.go`.
- Sources: WAF matches on both paths, sign-in failures, per-minute agent
  connection summaries, one certificate event per controller-run attempt and
  none per backoff poll.
- API: admin only; 401 without credentials; 403 for a viewer session and a
  viewer's token; invalid filters return 400 without internals; no write route.

### Results

- `go run ./scripts/check`: `All checks passed in 1m14s.`
- `go test ./... -count=1`: 385 top-level tests passed, 0 failed, 5 skipped.
- `npm run test:e2e`: 47 passed, including the 8 Security Events journeys, each
  run against the controller's own server and a real agent edge.

### Open points for acceptance

- A failed `self`-mode certificate attempt may be recorded once per issuer that
  Caddy tried.
- Whether failures before the ACME order (for example an offline validator)
  should count as certificate attempts; they currently do.
- API tokens have no admin scope, so an admin's read-only token can read this
  admin-only route, as it can other admin GET routes.
- Whether `security_events` belongs in backups.
- Default retention caps access-list, rate-limit and WAF events at 15,000 rows
  each within the 50,000-row limit.

## 2026-12-14: rebased onto management MFA and OIDC

- **Base revision:** `feature/security-events-and-access-logs` rebased onto
  `86f2a49` (management MFA and OIDC sign-in). ADR index conflicts resolved:
  0019 is management authentication, this record stays 0020.
- **New failure paths recorded as failed sign-ins:** a password attempt on an
  OIDC-only account (names the existing account), a wrong MFA or recovery code,
  and a rejected OIDC callback. An unreachable OIDC provider records nothing.
  Malformed requests record nothing.
- **Tests:** `TestFailedManagementSignInStepsAreSecurityEvents` in
  `internal/api/security_events_test.go`, seen to fail against the handlers
  before the change and pass after.
- **Results on the rebased branch:** `go run ./scripts/check`: all checks
  passed in 1m26s. `go test ./... -count=1`: all 26 packages ok.
  `npm run test:e2e`: 51 passed. A test fixture JWT in
  `internal/secevent/event_test.go` is now built from its parts so gitleaks,
  which scans commit history, does not flag it.

## 2026-12-14: rebased onto v0.2.0-beta

- **Base revision:** rebased onto `2b85158` (`v0.2.0-beta`). The changelog entry
  moved to Unreleased; slice 1 was not part of v0.2.0-beta.
- **Results:** `go run ./scripts/check`: all checks passed (419 passed, 5
  skipped). `npm run test:e2e`: 51 passed on the second run. The first run had
  one failure in `https.spec.ts` (session refresh returned 401); it passed 3 of
  3 alone on this branch and on master, and the full rerun passed, so it is
  recorded as an ordering-dependent flake outside this slice.

## 2026-12-15: slice 2 built (access logs)

- **ADR status:** Validated, unchanged. Decisions 2, 3, 4 and 6 are now
  exercised for access logs; decision 5 (logs never act) is unchanged because
  slice 3 is not built.
- **Plan and full evidence:** [../specs/security-events-slice-2-plan.md](../specs/security-events-slice-2-plan.md),
  increments I1–I8, each with its red and green runs.
- **Revision:** `aa56bfc` on `feature/security-events-and-access-logs`. Not
  deployed.
- **Tests:** acceptance tests for I3–I7 were written in a separate context
  and seen to fail before implementation. The I2 and I3 integration tests run
  against the pinned Caddy build.

### Decision 2: access logs stay on the server

- Caddy writes only opted-in hosts' requests to one file per server, with
  only the listed fields, and rolls it by size and age across all hosts; the
  pinned build proves the field list, masking, the forged-header case and
  both kinds of roll (`TestPinnedCaddyAccessLogEncoder`,
  `TestPinnedCaddyGeneratedAccessLog`, `TestPinnedCaddyAccessLogRollsByAge`).
  Rolled files had to be kept uncompressed: the pinned Caddy gzips them by
  default.
- With logging off for every host, the configuration is byte-identical to
  before (`TestAccessLogOffLeavesConfigByteIdentical`).
- No controller table holds access-log rows; pages are read from the server
  on request.

### Decision 3: controller and edge alike

- The controller's own server and an edge answer through one service and the
  same shared reader; identical files give identical pages
  (`TestAccessLogPagesMatchOnControllerAndEdge`,
  `TestAccessLogViewMatchesOnControllerAndEdge`). The generated sink differs
  only in its path. Every browser journey runs against both.

### Decision 4: sanitized, masking opt-in

- Paths lose the query string and secret-looking segments; masking happens as
  Caddy writes the row. The reader re-validates every field, and the
  controller re-validates an edge's rows and drops rows for hosts it did not
  ask for.

### Decision 6: logging yields to the control plane

- At most two log requests per server are outstanding; more are refused as
  busy. The agent answers off its message loop, so configuration is never
  queued behind a read (`TestConfigurationReachesEdgeWhileLogRequestsAreOutstanding`).
  One page read stays under 8 MiB of allocation on a 40 MiB log.
- The control-plane soak ran 1800 s on Windows with access logging on for
  every soak host, about 40 log lines a second per agent and a live tail open
  throughout. It passed every resource budget and the 15-second convergence.

### Departures and open points

- "Agent too old" is decided by a capability the agent reports, not its
  version number.
- At the initial slice 2 revision, rows showed 403 without a reason. The owner
  requested the Upstream label during I9; the follow-up below records its fix.
- The 8-hour soak was not repeated with logging on.
- A live tail uses 30 of the default 120 API requests a minute per client
  address.

## 2026-12-15: I9 combined review and closure

- **Revision:** `afbffbd` plus I9 review fixes in the feature worktree.
  [Combined review](../specs/security-events-slices-1-2-review.md) records
  findings, implementation and verification boundaries.
- **Fixed:** the requested Upstream label on upstream 403 rows; request-data
  sanitization before writing either generated log sink; and refusal events
  silently ignored when access logging selected Caddy's named error logger.
- **Pinned-Caddy integration:** `go test -tags integration -count=1
  ./internal/caddy` passed in 7.742s. The artifact was built from the exact
  `internal/caddybuild/build.sh` pins, including the patched Go toolchain.
  Generated-config tests inspect raw files for secrets and distinguish
  upstream 403 from access-list and rate-limit refusals with both sinks on.
- **Browser suite:** `npm run test:e2e`: 67 passed (2.8m). The label journey
  runs on the controller and a real outbound agent. The harness was built
  before the final Go-only named-logger fix; real-Caddy integration covers it.
  A final full rerun with that fix included had 66 passed and one failure in
  `https.spec.ts`: refresh returned 401 rather than 201, the same pre-existing
  flake recorded on the beta rebase. All feature journeys passed. The HTTPS
  project then passed 3/3 in isolation (9.1s), using
  `npm run test:e2e -- --project=chromium-https --repeat-each=3`.
- **Soak:** I8's 1800-second result remains tied to `aa56bfc`. No new 8-hour
  soak, deployment, push or pull request was performed during I9 resumption.
- **Privacy tradeoff:** write-time redaction hides all path segments of at
  least 20 characters, including long word slugs. Existing log files are not
  rewritten. Raw Caddy certificate error text becomes a fixed failure reason.
- **Final gate:** `go run ./scripts/check` passed in 1m10s on the complete
  I9 code and test changes: 522 tests, 517 passed, 0 failed, 5 skipped;
  frontend type-check, lint, build and audit passed. No affected Go
  vulnerabilities or secret-scan findings.

## 2026-12-15: merged for v0.2.1-beta

- **Revision:** merged to master as `64d16c6`, identical to branch head `9dee48f`.
  CI passed on the pull request, including the pinned-Caddy job on Linux.
- **Tests:** `go run ./scripts/check`: 560 tests, 555 passed, 0 failed, 5 skipped.
  Browser suite: 72 passed.
- **Soak:** 1800 seconds on `b162b84`, the final code, and 3600 seconds on
  `4bb7dbb`, both passed with logging on. Details, the second fresh-context review
  and the soak handle-check change are in
  [release readiness](../specs/security-events-release-readiness.md).
- **Added after the first I9 record:** limits on what an agent may report, live
  tail across a log roll, and applying configuration when a log cannot be opened
  ([spec](../specs/unwritable-log-directory.md)).
