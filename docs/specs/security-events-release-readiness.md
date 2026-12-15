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
- Second fresh-context review of slices 1 and 2 (2026-12-15), on top of
  `01af31d`. Regression tests were written in a separate context and failed
  before the fixes (nine tests). Findings fixed:
  1. An edge's security report could carry controller-only categories
     (`sign_in`, `agent_connection`), far-future times and unbounded counts.
     Node-sourced events (agent reports and the controller's own Caddy log)
     now go through `RecordNode`, which keeps only access list, rate limit,
     WAF and certificate events; `Sanitize` refuses events dated more than
     `MaxClockSkew` (5 minutes) ahead or counting above `MaxCount` (100,000).
  2. Live tail replayed old rows after a roll left the live file empty or
     holding a partial first line. Cursors now never name an unsigned file;
     they name the end of the newest earlier signed file.
  3. Configuration rollback dropped a proxy host's `access_log_enabled`.
  4. A read failure on the controller's own server returned a 500; it is now
     the `unavailable` state, as on an edge, with the cause logged.
  5. The agent responder stops answering and queuing once its connection has
     ended, even when the reply queue still has room.
  The review's goroutine-leak claim did not hold: connections were already
  cancelled per connection. One existing certificate test advanced a fake
  clock past real time; it now starts an hour in the past.
- Open for the owner: certificate events have no per-category limit, so a
  compromised edge can still age older events out sooner (recorded as a
  residual in `docs/security.md`).
- Full gate after these fixes: passed in 1m9s. The browser suite and the
  candidate soak were not re-run for these Go-only fixes.
- Candidate soak on `4d715c9` (1800 s, logging on, 4 agents): **failed** on
  one budget. 60 cycles in 1826 s, outage at 617 s, 15 expiry refreshes, no
  browser, HTTP, transport or authentication failures. Live tail: 787 polls
  (777 ok, 10 offline), 66,251 fresh rows, 12 restarts; about 70.4k lines per
  agent. Controller live memory −1 MiB. Controller handles after the outage
  restart rose 249 → 281 (+32, inside the 64 absolute budget) in four steps
  of 8 with flat runs of 7–19 cycles; the fitted slope, 0.73 per cycle, is
  over the 0.5 budget. I8 on `aa56bfc` showed +24 at 0.42. The cause is not
  yet established: the steps fit Go runtime thread growth, but thread count
  is not sampled, so a leak is not ruled out.
- Diagnostic soak on `4d715c9` with an external sampler recording the
  controller's handle and thread counts every 10 s:
  - Handle growth follows OS thread creation. Every handle step of 8–9
    coincides with one more thread, and handles stay flat while threads do.
    Before the outage restart threads rose 15 → 26 (handles 189 → 281); after
    it 19 → 26 (handles 218 → 284). Both processes levelled off at about 26
    threads. The access-log reader and the security-log follower close every
    file they open. This is Go runtime thread warm-up, not a handle leak; the
    soak's handle slope is fitted only to samples after the restart, so it
    measures that warm-up.
  - The run itself stopped at 21.4 min on a different, pre-existing page
    defect: after a create, the proxy-hosts list showed host 47 twice. A list
    reload that finished while the create was in flight already held the new
    host, and `appendItem` pushed it again. `appendItem` now replaces an item
    with the same id. Redirection, dead-host and certificate lists share the
    helper. No automated test forces this race; the browser suite passed
    67/67 after the change.
  - A second `controller.exe` not started by this soak ran during it; its
    origin is unknown and it exited on its own.
