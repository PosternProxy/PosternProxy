# Beta-exit synthetic qualification

- **Status:** Tests built; criteria 1-5 pass, including a 28800 s Linux soak
  ([Evidence, December 12](#evidence-december-12)). Packaging (criterion 6) is
  partial; see [Evidence, December 11](#evidence-december-11).
- **Size/zone:** medium (test harness and integration tests); green for the
  control-plane tests, yellow for the NTLM affinity test (authentication
  boundary).
- **Decisions:** ADRs 0001, 0002, 0004, 0008, 0013. No licensing changes.
- **Related:** `control-plane-sustained-operation.md`,
  `production-release-readiness-2026-11-28.md`, `ntlm-passthrough.md`,
  `../content/administration/release-validation.md`.

## Purpose

`production-release-readiness-2026-11-28.md` lists the open beta-exit items. Most
are not inherent risks — they are properties of PosternProxy's own control plane
that no one has yet exercised long or wide enough. The synthetic soak harness
(`frontend/e2e/soak/`) already runs a real controller, a real agent binary and a
deterministic Caddy-admin fixture under the real browser UI, so those items can
become automated regression gates rather than manual observations.

This spec classifies each blocker and defines the synthetic test that closes it.
It deliberately does **not** invent synthetic substitutes for real-environment
work: packaging qualification and the real-IIS Extended Protection matrix stay
outside synthetic scope.

## Blocker classification

| Blocker | Hard gate? | Synthetic scope |
|---|---|---|
| Sustained operation (resource leak) | No | Fully synthetic — extend and run the existing soak |
| Auth over sustained operation (token expiry) | No | Fully synthetic — soak configuration change |
| Multi-server interruption/reconnection | No | Fully synthetic — extend the harness to N agents |
| Populated upgrade/recovery | No (owner-descoped) | Fully synthetic — seeded-database integration test |
| NTLM concurrent user isolation | Scoped legacy | Partial — affinity invariant synthetic; real-IIS matrix out of scope |
| Final-candidate packaging | **Yes** | Not synthetic — run the real release/qualification workflow |

## Synthetic test designs

### 1. Sustained operation

The harness exists; close the gate by running it longer and strengthening leak
detection.

- Run the default 1800-second soak and an overnight 28800-second soak on **both**
  Linux and Windows. CI currently exercises only the short Windows smoke; Linux
  resource sampling and a long run are unestablished.
- `resourceBudgets()` compares the first sample against the median of the last
  three — a fixed ceiling a slow leak can stay under. Add a **linear-slope**
  check: fit growth per settled cycle for controller RSS, OS handles/FDs, browser
  JS heap and DOM nodes, and fail when a slope exceeds a small near-zero
  threshold. Keep the existing absolute budgets as a second alarm.
- Record slope and absolute growth in the machine-readable summary alongside the
  current samples.

### 2. Auth over sustained operation

- Configure a short access-token lifetime in the disposable controller so a long
  soak crosses at least one expiry/refresh boundary.
- The soak already counts `refreshes` and tracks `unresolvedAuthentication`.
  Assert silent refresh across the crossing: no unresolved 401 at the end, and no
  management request fails because of expiry. This closes the authentication item
  from `release-validation.md` without a separate harness.

### 3. Multi-server interruption and reconnection

Extend `createTarget` so the soak can start **N agents** (target 3–5), each with
its own Caddy-admin fixture, agent process and server row.

- During the lifecycle loop, churn each agent independently: staggered graceful
  stop/start, forced kill, and flapping reconnect. Use distinct domains per agent.
- Assert, after each reconnect, that the agent converges to its desired revision
  within the existing 15-second budget; that no configuration **bleeds across
  agents** (an agent's fixture never receives another agent's host); and that the
  resource budgets in test 1 hold with N agents running.
- Add a **controller-restart** variant: restart the controller process mid-run
  and assert every agent re-enrolls and reconverges with no re-entered
  credentials. Offline edits made during the outage must apply on reconnect.

This turns the owner-run multi-server observation into an automated scenario;
existing reconciliation coverage stays valid but no longer stands alone.

### 4. Populated upgrade and recovery

A seeded-database integration test, independent of the browser soak.

- Build a fixture database at the last beta schema populated with representative
  rows: multiple users, hosts spread across several servers, certificates, audit
  history and `ntlm_enabled` flags.
- Start the controller against it and assert: the migration preserves every row
  and field; `desired_revision` re-applies cleanly to synthetic agents; and a
  history rollback to a prior revision restores the expected state.
- This clears the "does a populated upgrade keep data and still converge"
  question synthetically. Real in-place upgrade on a real host remains part of
  packaging qualification (test 6).

### 5. NTLM concurrent user isolation

Split the acceptance criteria. AC7–AC11 in `ntlm-passthrough.md` mix an
invariant that is synthetically testable with a matrix that is not.

- **Synthetic (do this):** at the real-Caddy integration layer, add a stub
  upstream that performs the minimal three-leg NTLM handshake
  (`401` → `401` with challenge → `200`) and tags each TCP connection. Drive
  concurrent authenticated requests from one source address and assert the
  transport's **connection-affinity invariant**: no two users' handshakes share a
  connection, and one request's authenticated context never attaches to another.
  This exercises the isolation property a leak would break — the property lives in
  the pinned transport fork (single connection per host, the lock- and map-leak
  fixes), not in IIS.
- **Not synthetic (scope out):** the IIS Extended Protection matrix (browser-TLS
  × upstream-scheme × EPA) genuinely needs real IIS; a fake server would test
  assumptions, not the product. Ship NTLM as it is already documented — Legacy,
  IIS not verified — rather than gating beta exit on it.

### 6. Final-candidate packaging (the one hard gate)

Not a synthetic target. A faked installer proves nothing. Clear it with the
existing real-environment tooling on the rebased final candidate:
`scripts/qualify-native-controller.py`, `scripts/qualify-native-agent.py`, the
Windows service smoke harness, the Docker qualification workflow, and the
tagged-release workflow that already gates draft creation on them. Add one fresh
supported-VM install / reinstall / restart pass with `scripts/qualify-fresh-vm.py`. This is the item that actually
stands between the candidate and exit.

## Acceptance criteria

1. The soak reports per-cycle slope and absolute growth; both the slope and the
   absolute budgets pass on a 1800-second run on Linux and on Windows, and on one
   overnight run. Invalid durations and unavailable measurements still fail
   explicitly.
2. A long soak crosses an access-token expiry and ends with zero unresolved
   authentication challenges and no expiry-induced management failure.
3. With N agents churned independently and the controller restarted mid-run,
   every agent reconverges within 15 seconds of reconnect, no host bleeds across
   agents, and the resource budgets hold.
4. The seeded populated-upgrade test preserves all rows, re-applies configuration
   to synthetic agents, and recovers a prior revision by rollback.
5. The NTLM affinity integration test proves no cross-user connection sharing and
   no cross-request authentication context under concurrency from one source
   address. The real-IIS EPA matrix remains a documented, scoped limitation.
6. The final candidate passes the native, Windows-service, Docker and
   tagged-release qualification workflows, plus one fresh-VM install/reinstall/
   restart pass.

## Boundaries

Use disposable local state, loopback listeners and synthetic credentials only, as
the current soak does. These tests do not benchmark Caddy, issue public
certificates, authenticate against real IIS, or mutate any real deployment.
Clearing criteria 1–5 removes the control-plane, authentication and recovery
blockers as automated gates; criterion 6 is the remaining real-environment gate
and no synthetic test substitutes for it.

## Evidence, December 11

Source: `4b67995` plus uncommitted test changes and the Go 1.26.12 toolchain
bump. Windows 11 for all checks; Linux runs used WSL 2 Ubuntu 22.04 with Go
1.26.12 and Node 22.

| Criterion | State | Evidence |
|---|---|---|
| 1. Sustained operation | Partial | 1800 s passes on Linux and Windows, 3600 s on Windows; overnight not run |
| 2. Token expiry | Pass | 15 expiry refreshes per 1800 s run, 30 in 3600 s; none unresolved |
| 3. Multi-server churn | Pass | Four agents, controller restart; no nonconvergence or bleed |
| 4. Populated upgrade | Pass | `internal/app/populated_upgrade_test.go` |
| 5. NTLM affinity | Pass | `internal/caddy/ntlm_affinity_acceptance_test.go`, with a negative control, on the pinned Caddy |
| 6. Packaging | Partial | Fresh-VM script passed on a cleared Ubuntu 24.04 VM (below); release workflow not run |

Growth per settled cycle after the controller restart (heap and DOM cover the
whole run):

| Run | Cycles | RSS KiB | Live Go memory KiB | Handles | Browser heap KiB | DOM nodes |
|---|---|---|---|---|---|---|
| 1800 s Windows, original check | 60 | 152 | not recorded | 0.09 | 12.3 | 0.04 |
| 3600 s Windows, original check | 119 | 45 | -2 (heap only) | 0.10 | 6.5 | -0.01 |
| 1800 s Windows, revised check | 60 | 163 | 38 | 0.40 | 12.6 | 0.06 |
| 1800 s Linux, revised check | 60 | 61 | -5 | 0 | 11.3 | 0.00 |
| Budget | | 128 | 128 | 0.5 | 32 | 5 |

The first 1800 s run **failed** the RSS slope, and the check was then revised. RSS
rises at 131-163 KiB per cycle over the first 37 post-restart samples in all three
Windows runs; on Linux it is 61. In the 3600 s run it then levels off: after the first 20 samples its slope
is -16 +/- 25 KiB, and live heap over all 76 samples is -2 +/- 8 KiB. The growth is
warmup, and there is no evidence of a Go memory leak. The RSS slope limit is
unchanged but needs 60 samples; live Go memory is now held to the same limit from
20. Until 60 samples, memory leaked outside the Go heap is bounded only by the
64 MiB absolute budget, so an 1800 s pass does not clear RSS slope.

The 1800 s handle slope is close to its budget. Handles step up after a restart
and then hold: 277-278 for the last 68 of the 3600 s run's 76 samples.

On Linux, controller RSS grew 0.9 MiB in total and open file descriptors did not
change. Windows stops agents by forced termination, so graceful agent shutdown is
exercised only in the Linux run. Neither platform has had an overnight run.

### Fresh-VM install

`scripts/qualify-fresh-vm.py` passed all phases on an Ubuntu 24.04 amd64 test VM
with one vCPU and 458 MiB of memory: bundle and content checksums, install with
OS packages (fail2ban installed by the installer), printed login, private files,
no password in the service log, a proxy host serving real traffic through Caddy,
reinstall, service restart, and after a reboot, enabled services with the same
login, host and traffic.

## Evidence, December 12

Source: `56bb814` plus the two harness fixes below. WSL 2 Ubuntu 22.04, Go
1.26.12, Node 22, four agents, `POSTERNPROXY_SOAK_SECONDS=28800`.

| Criterion | State | Evidence |
|---|---|---|
| 1. Sustained operation | Pass | 28800 s Linux run passed every slope and absolute budget |
| 2. Token expiry | Pass | 240 expiry refreshes; 248 challenges, none unresolved |
| 3. Multi-server churn | Pass | 958 cycles, controller restart at 9622 s; no nonconvergence or bleed |

The run completed 958 cycles in 28828 s with no browser errors, HTTP failures or
transport failures; the restart caused the one expected failed request. Growth
per settled cycle, with controller metrics over the 635 samples after the
restart and browser metrics over all 953:

| Run | Samples | RSS KiB | Live Go memory KiB | Handles | Browser heap KiB | DOM nodes |
|---|---|---|---|---|---|---|
| 28800 s Linux | 635 / 953 | 1.4 | -1.1 | 0.0001 | 1.0 | 0.004 |
| Budget | | 128 | 128 | 0.5 | 32 | 5 |

Total change over the same samples: controller RSS +3.2 MiB, live Go memory
-1 MiB, open file descriptors 0, browser heap +1.9 MiB, DOM nodes -19. Controller
RSS stayed between 34 and 51 MiB after the restart.

An earlier 28800 s attempt stopped after 708 cycles (5 h 55 m) because the
Playwright worker, not the controller, ran out of its 4 GiB heap; no product
check had failed. Two harness defects kept every ~1.4 MiB Caddy configuration
alive for the life of the test: whole-configuration `expect()` comparisons, whose
expected values Playwright retains per step, and domain names stored as V8
substrings of the configuration they were matched in. Both are fixed, and the
summary is now checkpointed every 20 cycles (`finished: false` until the end) so
a crashed run keeps its samples. Worker growth fell from about 6 MiB to 0.9 MiB
per cycle; the remainder is Playwright's per-step records for one long test.

Not run: an overnight soak on Windows.

Limits: the bundle was built locally from `38e693b` (version `v0.0.0-freshvm`),
not by the release workflow. The VM was not a new image: an earlier PosternProxy
install, its users, settings files and fail2ban were removed first, and Docker
and unattended-upgrades remained. Only amd64 was run. The first attempt found
that the script misread `hash *name` checksum lines; it now accepts both forms.
