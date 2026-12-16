# Security events and access logs: release readiness

- **Date:** 2026-12-15.
- **Status:** complete; merged to master as `64d16c6` on 2026-12-15 for
  v0.2.1-beta.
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
  - Large handle steps came with new OS threads, which points to Go runtime
    thread warm-up after a restart. Before the outage restart handles held at
    281 for the last six minutes. After it they were still rising (218 → 284)
    when the run stopped, so this run alone does not show that they level off.
    The earlier 3600 s run does (277–278 for its last 68 samples, see
    [beta-exit qualification](beta-exit-synthetic-qualification.md)). Several
    thread increases cost no handles, so raw thread count is a poor measure.
  - The run itself stopped at 21.4 min on a different, pre-existing page
    defect: after a create, the proxy-hosts list showed host 47 twice. A list
    reload that finished while the create was in flight already held the new
    host, and `appendItem` pushed it again. `appendItem` now replaces an item
    with the same id. Redirection, dead-host and certificate lists share the
    helper. No automated test forces this race; the browser suite passed
    67/67 after the change.
  - A second `controller.exe` not started by this soak ran during it; its
    origin is unknown and it exited on its own.
- Soak handle check changed with the owner's agreement: the per-cycle slope
  leaves out handles that belong to runtime threads.
  - A probe Go program showed each new runtime thread holding four handles: one
    thread, two timers and one wait packet. The discount is therefore 4 per
    thread handle the controller owns, not the 8 first estimated; Windows pool
    threads, which the controller does not own handles to, get no discount.
  - The 64-handle absolute budget still counts every handle, so unbounded thread
    growth still fails. The 0.5 slope budget is unchanged, and Linux, where
    threads hold no descriptors, is unaffected.
  - Each sample now records handle counts by type in the soak summary, so a
    later failure names what grew. `frontend/e2e/resource-growth.spec.ts` covers
    thread growth alone, a leak hidden behind thread growth, and the absolute
    budget.
- Candidate soak on `a34ba59` (1800 s, logging on, 4 agents): **passed**.
  60 cycles in 1831 s, outage at 617 s, 15 expiry refreshes, no browser, HTTP,
  transport or authentication failures. Live tail: 672 polls (657 ok, 15
  offline), 62,266 fresh rows, 17 restarts; about 70.8k lines per agent.
  Controller live memory −3 MiB, browser heap +1.1 MiB.
  - Handles after the restart rose 264 → 297 (+33 of the 64 allowed). Without
    thread handles the slope was 0.02 per cycle; unadjusted it was 0.98, so this
    run would have failed the previous check.
  - By type, from first to last sample: events +12, thread handles +8, timers +8,
    wait packets +4, files +1. Files did not accumulate.
  - In the controller, thread handles rise by two per step, not one as in the
    probe, and events rise too; the ratio of four handles per thread handle held
    all the same. Handles were flat for the last 13 samples. A 30-minute run does
    not prove that threads stop growing, and the slope no longer measures it; only
    the absolute budget does. A longer run would settle it.
- Pinned-Caddy integration suite re-run on `a34ba59`: passed (Caddy, services and
  agent packages).
- One-hour soak on `4bb7dbb` (3600 s, logging on, 4 agents): **passed**. 119
  cycles in 3627 s, outage at 1222 s, 30 expiry refreshes, no browser, HTTP,
  transport or authentication failures. Live tail: 1,488 polls, 130,006 fresh
  rows; about 140.7k lines per agent.
  - Thread growth levelled off: handles after the restart rose 264 → 288 by
    cycle 79 and then held at 288 through cycle 119. The unadjusted slope was
    0.27 per cycle, so this run also passes the earlier, unadjusted check.
  - Controller RSS slope, enforced at this length, was 91 KiB per cycle against
    128 KiB, with +8.7 MiB in total; live memory grew 1 MiB.
  - One tail poll answered "agent too old" during the run. The agents were all
    current; the likely cause is a poll between an agent reconnecting and its
    first status report. Not confirmed.
- CI's pinned-Caddy job failed twice on Linux at `4bb7dbb`: the two-agent
  acceptance test used the installer's `/var/log/posternproxy-waf`, which the CI
  user cannot create. Fixed in `87b4e83` by giving each test agent its own log
  directory; the whole job then passed on Linux.
- Open: the same happens on a server that lacks that directory (installed before
  v0.2.0-beta and not reinstalled). Caddy rejects the whole configuration when
  any host there uses an access list, a rate limit or a certificate Caddy obtains
  itself. The last applied configuration keeps serving.
- The log-directory upgrade risk above is fixed
  ([spec](unwritable-log-directory.md)): when Caddy refuses a configuration
  because it cannot open one of PosternProxy's logs, the configuration is applied
  without that log and the status names it, on edges and the controller alike.
  Tests were written in a separate context and failed first, including one
  against the pinned Caddy.
- Candidate soak on `b162b84` (1800 s, logging on, 4 agents): **passed**. 60
  cycles in 1830 s, outage at 617 s, 15 expiry refreshes, no browser, HTTP,
  transport or authentication failures. Live tail: 784 polls (772 ok, 12
  offline), 65,823 fresh rows. Handles rose 264 → 281; the slope was 0.03 per
  cycle adjusted and 0.33 unadjusted, so it also passes the earlier check. Live
  memory did not grow. Controller RSS grew 0.8 MiB; its fitted slope, 139 KiB per
  cycle, is over the 128 KiB budget but is not enforced below 60 samples. The
  one-hour run on `4bb7dbb`, where it is enforced, passed at 91 KiB.
- Full gate on `b162b84`: 560 tests, 555 passed, 0 failed, 5 skipped. Browser
  suite: 72 passed. The whole pinned-Caddy CI job passed on Linux, and so did the
  original two-agent test that failed in CI, unchanged and without the log
  directory.
