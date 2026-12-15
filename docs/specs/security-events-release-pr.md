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

- Full gate: 531 tests, 526 passed, 5 skipped; Go analysis and security scans,
  frontend type-check, lint, build and dependency audit passed.
- Complete pinned-Caddy integration suite passed.
- Full browser suite: 67 passed. HTTPS restoration test also passed 20 repeats.
- Priority, saturation and reconnect regressions passed repeated runs.
- Documentation site built successfully; the existing Hugo hint-shortcode
  deprecation warning remains.
- Bounded-decoding regression limits allocations for oversized agent arrays.
- Final-candidate 1800-second logging-enabled soak: pending on the decoder fix.
  The earlier `6081a4f` run was deliberately interrupted after 20 cycles and
  is not counted as a completed soak.

## Release scope and operator notes

Slices 1 and 2 ship together; the explicit add-to-access-list action is a
separate slice. No automatic configuration changes are triggered by logs.
Licensing, route authentication and outbound-only agents are preserved.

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
