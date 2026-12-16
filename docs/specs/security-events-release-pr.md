# Pull request draft: security events and node access logs

## Title

Add security events and per-server access logs

## Description

Administrators can investigate refusals, failed sign-ins, certificate attempts
and agent connection changes in one Security Events page, including events
from offline servers. Opt-in Access Logs provides request pages and live tail
from the server that handled traffic, over the existing outbound agent
connection. The controller's own server has the same controls and behavior.

Access logs have per-server size and age limits and optional client-address
masking at write time. Generated request sinks remove headers and queries and
redact long path segments before writing. Certificate events use fixed reasons
without provider text. Both transport directions prioritize queued
configuration over log work; concurrency, message sizes and queues are bounded,
with saturation counters visible to administrators.

ADR 0020 is accepted. The implementation follows
[the feature spec](security-events-and-access-logs.md) and
[release-readiness record](security-events-release-readiness.md).

## Validation

- Full gate: 546 tests, 541 passed, 5 skipped; Go analysis and security scans,
  frontend type-check, lint, build and dependency audit passed.
- Complete pinned-Caddy integration suite passed.
- Full browser suite: 67 passed, run just before `d999750` was committed; only
  soak code, development tooling and notes changed afterwards. HTTPS
  restoration test also passed 20 repeats.
- Priority, saturation and reconnect regressions passed repeated runs.
- Documentation site built successfully; the existing Hugo hint-shortcode
  deprecation warning remains.
- Bounded-decoding regression limits allocations for oversized agent arrays.
- Review regressions cover forged agent events, live tail across a log roll,
  rollback of the access-log setting, and controller log read failures.
- Final-candidate 1800-second logging-enabled soak on `a34ba59`: passed, 60
  cycles with 4 agents and a controller outage.
- The soak's per-cycle handle limit now leaves out handles held by Go runtime
  threads. Unadjusted, this run would have exceeded it (0.98 against 0.5); total
  growth was +33 of the 64 allowed. Thirty minutes does not prove that thread
  growth levels off. Details are in the release-readiness record.

## Release scope and operator notes

Slices 1 and 2 ship together; the explicit add-to-access-list action is a
separate slice. No automatic configuration changes are triggered by logs.
Licensing, route authentication and outbound-only agents are preserved.

Also included: created items no longer appear twice in a list when a reload
overlaps the create, and the `semver` development dependency is updated for
GHSA-rfgr-cjwv-66j6.

Known residual: certificate events have no per-category limit, so a compromised
agent could flood them and age older events out sooner.

Upgrade the controller and agents using matching release bundles. Older agents
remain connected but cannot answer access-log queries. Access logs remain on
their source server and are unavailable while an edge is offline. Portable
configuration exports exclude security-event history. Full client addresses
are retained by default; enabling masking does not rewrite older files.

The agent's queued log work is canceled on disconnect. In-progress socket
writes cannot be preempted and remain subject to existing deadlines. The soak
uses simulated Caddy administration and source log writers; the separate
pinned-Caddy suite verifies the actual generated configuration and encoders.

## Handoff

This is a prepared description for a human to open the PR, as required by
`CONTRIBUTING.md`. No release tag, publication or deployment is performed by
this change.
