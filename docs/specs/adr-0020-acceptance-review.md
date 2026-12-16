# ADR 0020 acceptance review

- **Date:** 2026-12-15.
- **Status:** accepted by the owner on 2026-12-15. The observations below
  record the review before the release-readiness fixes; current verification
  is in [security-events-release-readiness.md](security-events-release-readiness.md).
- **ADR:** [0020](../adr/0020-security-events-and-node-access-logs.md).
- **Evidence:** [implementation and verification](../evidence/0020-security-events-and-node-access-logs.md).
- **Scope:** architectural acceptance of security events and access logs,
  distinct from release approval and delivery of slice 3.

## What accepting the ADR means

| Decision | Operator consequence | Assessment |
|---|---|---|
| Store security events centrally | Events remain visible during edge outages; the controller holds visitor addresses and security history. Defaults: 30 days or 50,000 events, with traffic-driven categories capped at 15,000 each. | Supported by storage, retention, attribution and offline tests. |
| Keep access logs on their source server | No central traffic archive; an offline edge's access log is unavailable until it reconnects. Each host opts in; size and age are configured per server. | Supported by reader, transport, configuration and integration tests. |
| Give controller and edges the same capabilities | One page and query contract for both; only edge availability differs. Local file reads and agent transport implement the same operation. | Supported by parity tests and browser journeys. |
| Sanitize before storage or transmission | No request headers or queries in the generated request sinks; full trusted client IPs by default; opt-in masking at write time. Long path segments are hidden even when they are readable slugs. | Tests prove concrete filters, not a universal ability to recognize every possible secret in arbitrary text. See clarification below. |
| Logs never change configuration automatically | Logs inform an administrator. A later add-to-list action must use existing validation, audit and revision handling. | Automatic mutation is absent. Slice 3's manual action is still unbuilt and is not accepted as delivered. |
| Protect the control plane from log load | Bounded reads, messages and concurrent queries; busy refusals rather than growing queues. | Bounds and normal-load convergence are tested. The current code does not establish strict message priority or drop counters as the ADR currently promises. |

## Clarifications before recording acceptance

1. **Decision 6:** controller log requests and configuration share the same
   outbound FIFO; the agent selects between configuration input and log
   replies without an explicit priority. No log-drop counter was found in
   the reviewed agent/security-log pipeline. The 30-minute soak proves its
   budgets for that workload, not a guarantee under every slow connection.
   Prefer retaining strict priority and loss visibility as explicit
   implementation obligations, rather than describing them as already
   established. If the owner prefers the bounded shared-queue design, revise
   the decision explicitly and accept that tradeoff.
2. **Decision 4:** define sanitization in terms of excluded fields and tested
   redaction patterns. Current write-time path filtering hides every segment
   of at least 20 characters; old files are not rewritten. Caddy certificate
   error text becomes a fixed reason. Controller certificate reasons pass
   through whitespace/length normalization, not a general secret detector.
   Do not interpret this review as proof that arbitrary messages can never
   contain secrets; audit those sources before release.
3. **Local versus central storage:** clarify that the controller does not
   persist copies of an edge's access logs. Its own local Caddy still writes
   that server's source access log, as required by parity.
4. **Live tail:** the accepted transport is ordinary polling every two
   seconds, stopped after ten minutes. No persistent agent tail session
   exists. This costs 30 API requests per minute per open tail.

## Earlier owner questions and recommendations

- **Certificate attempts:** accept one failed event per issuer attempted on
  a self-managed server, and count pre-order failures such as an unavailable
  validator. This preserves operationally useful failed-attempt visibility.
- **Read-only API tokens:** accept log reads by a token belonging to an admin
  with the applicable read scope, matching existing admin GET behavior.
  Document that such a token can read visitor addresses and paths.
- **Portable backups:** keep event history outside the configuration export,
  matching the current implementation. State explicitly that exporting
  configuration does not preserve security history. Disaster recovery of the
  controller database is a separate concern.
- **Category limits:** accept 15,000 each for access-list, rate-limit and WAF
  events within the 50,000 total, preserving room for other event categories.
- **Soak:** the 1800-second run is evidence on `aa56bfc`, before I9 fixes.
  Repeating eight hours is an owner release decision, not proof required to
  choose where logs live. Strict priority and loss visibility still need
  direct tests if retained as requirements.

## HTTPS test failure

Observed: refresh intermittently returns 401 instead of 201; the final
full run had 66 passes and that failure. An earlier full run passed 67/67;
the HTTPS test then passed 3/3 alone. The same symptom was documented before
the access-log work.

Likely cause from source inspection: after `page.reload()`, the test checks
only that the URL is `/dashboard`, which was already the URL before reload.
The app's router guard restores its session through `/api/auth/refresh`;
the test can issue a raw `fetch` to that endpoint before restoration ends.
That raw request bypasses the auth store's shared refresh promise. Two
requests using the same single-use refresh token can leave one rejected by
the database's compare-and-swap rotation. Missing a new access token then
explains the subsequent authenticated mutation returning 401.

This diagnosis has not been confirmed with a captured overlapping-request
timeline. Next verification: capture both refresh requests without logging
tokens, wait for successful post-reload authenticated initialization before
the test's manual refresh, and rerun the full suite. Do not add retries or
weaken refresh-token rotation to hide the failure. Multi-tab concurrent
refresh behavior is a separate production case worth checking.

## Recommendation

Accept the central-events/local-access-logs architecture in principle.
Resolve decision 6's strict-priority and counter wording, record the privacy
contract and earlier owner choices, and then record owner acceptance.
Acceptance does not certify slice 3 or waive the HTTPS investigation and
remaining release checks. The owner subsequently accepted this recommendation;
ADR 0020 is Accepted and the implementation obligations remain release gates.
