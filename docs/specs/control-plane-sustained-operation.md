# Synthetic sustained control-plane operation

- **Status:** Built; 30-minute runs pass on Linux and Windows, and a 60-minute run
  on Windows. The overnight run is pending. Current evidence: `beta-exit-synthetic-qualification.md`.
- **Size/zone:** medium, test harness only; no production API or auth changes.
- **Requested by:** the owner: "we need a synthetic test for sustained operation";
  clarified that PosternProxy's responsibility is the UI configuring Caddy.
- **Decisions:** ADRs 0001, 0002, 0004, 0008. No licensing changes.

## Scope and boundary

Exercise the real browser UI, controller API/database, configuration translation,
and outbound agent repeatedly against a deterministic Caddy admin fixture.
The fixture records accepted configuration and can reject a load without
replacing it. Existing pinned-Caddy traffic acceptance remains the separate test
of generated configuration with real Caddy; this soak does not benchmark Caddy,
authenticate NTLM or establish actual proxy traffic or public TLS issuance.

Use disposable local state, loopback listeners and synthetic credentials only.
Keep the ordinary browser suite short; sustained operation is a separate opt-in
command. Default observation is 30 minutes, with a shorter selectable smoke run.

## Acceptance criteria

1. Repeat create/edit/disable/enable/delete through the UI, verifying persisted
   state, acknowledged revisions and actual configuration received by the target.
   No stale host may remain after deletion, and application must converge within
   15 seconds after each operation.
2. Reject configuration deliberately, verify saved-versus-applied failure state
   and retained last accepted config, then retry through the UI and recover.
3. Disconnect/restart the real outbound agent periodically; changes saved while
   disconnected must converge after reconnect without re-entering credentials.
4. Keep the same browser page alive across repeated SPA navigation and mutations.
   Fail on uncaught browser errors, unexpected management HTTP failures or
   nonconvergence. Do not mask errors through retries or weaken management limits.
5. Sample controller RSS and OS handles/file descriptors, browser JS heap and DOM
   counts after warmup and repeated settled cycles. Report elapsed time, completed
   cycles, failed assertions and samples without tokens/config/credentials.
   Default settled-growth budgets: controller RSS +64 MiB, handles/FDs +64,
   browser JS heap +32 MiB, DOM nodes +2000 against warmed baseline. These are
   bounded regression alarms, not proof of absence of every leak.
6. Record a machine-readable result even on failure, stop owned processes and
   clean disposable files. Invalid durations and unavailable measurements fail
   explicitly (supported duration: 180–86400 seconds). Preserve the existing
   short suite and its refusal behavior. A cycle takes at least 30 seconds to
   respect unchanged management rate limits; use at least three warmup cycles
   and three measured cycles.

## Evidence limits

The initial smoke exposed a real server-picker stacking defect: its backdrop
was teleported outside the sidebar's stacking context, placing it above the
dropdown. Keeping both in the sidebar allows menu selection while retaining
outside-click dismissal. `frontend/e2e/server-picker.spec.ts` retains the
selection/filtering regression in the ordinary browser suite.

The harness also needs the host-list page mounted before selecting a server,
because that page loads the server store. Soak mode supplies a local admin
fixture as well as the remote target, avoiding intentional dead-Caddy health
errors from the ordinary refusal tests. Those refusal tests keep their existing
dead-Caddy fixture.

Database history/audit rows intentionally accumulate during mutations. Report
resource observations rather than treating all durable storage growth as a leak.
No real deployment is mutated. A short smoke validates the harness only; sustained
qualification requires the selected full duration to finish successfully.

## Local verification, November 28

- Source: `b07bbd8` plus this uncommitted harness and server-picker fix.
- `POSTERNPROXY_SOAK_SECONDS=180 npm run test:soak`: passed in 183.47 seconds
  on Windows, six complete lifecycle cycles, including two rejected-apply/retry
  and two offline-edit/reconnect sequences. No browser exceptions, HTTP failures,
  transport failures or unresolved authentication challenges were recorded.
- Warmed sample: controller RSS 77,123,584 bytes, 235 handles; browser JS heap
  12,852,312 bytes and 268 DOM nodes. Median of the last three samples:
  controller RSS 80,003,072 bytes, 243 handles; browser heap 13,048,604 bytes
  and 268 DOM nodes. All settled-growth budgets passed.
- Machine-readable smoke evidence retained locally in
  `tmp/control-plane-soak-smoke-2026-11-28.json`; future runs write beneath
  `frontend/soak-results/`.
- Invalid duration 179 seconds was rejected before harness startup.
- `go run ./scripts/check`: passed in 59 seconds (252 Go tests passed, four
  environment skips; both-platform analysis, security scans and frontend checks
  passed with no reported vulnerabilities). `npm run test:e2e`: all 18 current
  ordinary browser tests passed in 31.6 seconds, including server selection.
  Hugo and `git diff --check` also passed.
- Independent review found no remaining actionable defects after adding
  transport/auth failure monitoring, independent observer-session refresh,
  bounded UI actions and the server-picker fix. The first selector run failed
  on the real backdrop obstruction before the fix.
- The shared Caddy admin fixture is used only for the opt-in soak; ordinary
  refusal tests retain their dead-Caddy target. Linux resource sampling and an
  actual access-token expiry crossing were not exercised by this short Windows
  run. Neither a 30-minute nor an overnight pass is claimed.
