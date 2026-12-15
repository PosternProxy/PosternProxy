# Security events and access logs: release readiness

- **Date:** 2026-12-15.
- **Status:** in progress, authorized by the owner for release preparation.
- **Branch:** `feature/security-events-and-access-logs`.
- **Scope:** slices 1 and 2, including the existing I9 review changes.
- **Decision:** ADR 0020 accepted by the owner; retain its priority, loss
  visibility and privacy requirements. Slice 3 remains out of scope.

## Completion criteria

1. Separate bounded low-priority log transport from control messages; queued
   configuration wins over queued log work on controller and agent. Provide
   counters for refused or dropped log work and direct saturation tests.
   Apply protocol array caps during JSON decoding, before a compromised agent
   can cause allocations proportional to an oversized record count.
2. Prevent external certificate error text from becoming stored security-event
   reasons; test controller and edge sanitization at their boundaries.
3. Confirm and correct the HTTPS test's session-restoration race without
   weakening refresh rotation, CSRF, cookies or session validation. Exercise
   the regression repeatedly and run the complete browser suite.
4. Pass `go run ./scripts/check` and the complete pinned-Caddy integration
   suite on the finished code. Run the logging-enabled 1800-second soak again
   on the release candidate and record resource and convergence results.
5. Reconcile spec, ADR acceptance, evidence, user docs and changelog. Prepare
   a reviewable branch and human PR description; agents do not open PRs.

## Constraints and release boundary

Keep the outbound-only agent model, single-binary controller, existing route
auth classes and dual licensing. Do not change the unrelated main checkout.
No release tag, publication or deployment is part of this readiness work.
An eight-hour soak is not a prerequisite in the agreed slice 2 criteria;
record the actual tested duration without implying longer evidence.

## Evidence

- Owner acceptance recorded in ADR 0020 and its index. Original requirements
  retained; no licensing, route-auth or inbound-agent change.
- New queue saturation and controller certificate-error tests failed before
  implementation. Saturation now preserves control capacity and avoids
  spawning blocked busy responders; a socket-level test verifies config-first
  ordering over 20 connections. Priority/saturation tests passed 10 repeats.
- Certificate events now use a fixed failure reason at the source and shared
  validation boundary, with no provider text or issuer detail retained.
- Agent access-log pages are rechecked against the requested row limit and
  the reader's 1 MiB encoded-row limit, even for a forged agent response.
- HTTPS restoration waits for successful `/api/auth/me` after reload before
  its manual refresh. No authentication behavior changed. The corrected test
  passed 20/20 (41.3s).
- `go run ./scripts/check`: passed in 1m13s (529 tests, 524 passed, 5 skipped)
  before the final connection-scoped cancellation fix.
- Complete pinned-Caddy integration suite: passed (7.855s).
- Reconnect regression reproduced log work surviving a closed connection;
  added connection-scoped cancellation. Final gate and 1800-second soak follow.
- Complete browser suite: 67/67 passed (2.7m) with the corrected HTTPS test
  and counter-display assertions. The final Go-only reconnect fix is covered
  directly by ten regression repeats and the final-candidate soak.
- Refreshed `origin/master`: still `2b85158`, already an ancestor of this
  branch. No rebase or conflict resolution was needed.
- Final full gate, including connection-scoped cancellation: passed in 1m2s;
  530 tests, 525 passed, 0 failed, 5 skipped. Candidate soak is next.
- Additional overload regression on `6081a4f`: a 300 KiB JSON array with
  100,000 empty records allocated about 60 MiB for access pages and 68 MiB for
  security reports before post-decode caps. The first soak was deliberately
  stopped after 20 successful cycles to bound decoding before release. Its
  partial result is not a completed soak. A fresh candidate and full soak
  are required after the decoder fix.
- Bounded decoding regression passed three repeats, and the full gate passed
  in 1m10s: 531 tests, 526 passed, 5 skipped. Native integration packages all
  passed again (Caddy 8.972s, services 31.204s, agent 0.868s).
