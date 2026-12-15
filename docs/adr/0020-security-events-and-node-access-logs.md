# 0020. Security events are stored at the controller; access logs stay on each server

- **Status:** Accepted by the owner on 2026-12-15 after reviewing the slice 1
  and slice 2 evidence. Control-plane priority, bounded logging with loss
  counters, and sanitization remain implementation requirements for release.
- **Date:** 2026-12-11
- **Deciders:** Michael (owner)
- **Topics:** security, observability, agent-protocol, data-retention
- **Extends:** [0004](0004-outbound-only-agent.md) (logs travel only on the agent's own outbound connection) and [0016](0016-coraza-waf-module.md) (generalizes its WAF match pipeline)

## Context

Administrators need to see refusals, failed sign-ins, certificate failures and
the traffic a host received, including on remote servers, without shell access
(issue #2). Two kinds of record differ by orders of magnitude: security events
are rare and valuable, and must stay visible while a server is offline; access
logs are one record per request and can exceed what a small server's agent or
the controller can move or store.

The WAF Matches page already moves one kind of security record from each server
to the controller: a Caddy file logger, a tailed offset that advances only after
delivery, bounded `waf_report` batches over the outbound WebSocket, attribution
to the authenticated server, re-validation, and a fixed row cap.

Copying every request to the controller would make it a bottleneck and turn it
into a store of every visitor's traffic. Reading logs on demand by SSH or an
inbound port would break ADR 0004.

## Decision

1. **Security events are pushed to and stored at the controller.** Access-list
   and rate-limit refusals, WAF matches, failed sign-ins, agent connection
   changes and certificate attempts become sanitized events in one controller
   table with per-category limits and time-based retention. Agents send them in
   bounded batches over their existing connection, generalizing the WAF report;
   the controller attributes them to the authenticated server and re-validates
   every field.
2. **Access logs stay on the server that handled the traffic.** Caddy writes
   them, when a host opts in, to size- and age-capped files under one quota per
   server. Filtered pages and a time-limited live tail are fetched on request
   from that server: an edge answers over its agent connection, and the
   controller's own server answers through the same request interface. The
   controller stores no access-log rows.

   This excludes persisted copies of an edge's records; the controller's own
   Caddy keeps its local source log. Live tail polls every two seconds for at
   most ten minutes, with no persistent agent-side tail session.
3. **The controller's own server and edge servers are indistinguishable to an
   administrator.** Every log capability, API and page works the same for both;
   a mechanism an edge needs is the mechanism the controller's own server uses.
   The only visible difference is that an edge can be offline.
4. **Records are sanitized before they are written or sent.** No bodies,
   headers, query strings or secrets, and secret-looking path segments are
   redacted. Full trusted client addresses are kept by default, for incident
   investigation; masking access-log addresses is an operator opt-in.

   Sanitization uses an explicit field contract and tested redaction patterns,
   rather than claiming recognition of every possible secret. Generated
   request logs redact path segments of at least 20 characters, including
   word slugs. Upgrades do not rewrite existing files.
5. **Logs never act.** No event or log row changes configuration. Adding a client
   to an access list is an admin action through the existing access-list and
   revision workflow, audited with its source event.
6. **Logging yields to the control plane.** Log batches and pages use bounded
   queues with drop counters, behind configuration messages, so logging cannot
   delay configuration delivery or proxied traffic.

   Queued control messages take priority over queued log work. An already
   started socket write cannot be interrupted; bounded messages and write
   deadlines still apply. Queue refusals and dropped responses are counted
   and exposed to administrators; retried records are not reported as lost.

## Consequences

- Easier: one place to review security-relevant events from every server, kept
  through agent outages; per-request detail available when a server is online,
  without new network paths.
- Harder: the agent protocol gains event, query and tail messages that must be
  versioned and tested; every server stores visitor data at rest, which needs
  access control, retention limits and optional masking; a compromised agent
  can submit misleading events for its own server, so events are evidence for
  an admin, never triggers.
- Now a rule: no access-log rows at the controller; no logging path other than
  the agent's own outbound connection; no log-triggered configuration change;
  no log capability for the controller's own server that edges lack, or the
  reverse.
  Checks to add: protocol tests for attribution and refusal of foreign records,
  a test that configuration with logging off is byte-identical, browser
  journeys run against both the controller's own server and an edge, and the soak
  with logging on holding the existing resource and convergence budgets.

## Evidence

### Owner acceptance choices

The owner accepted the recommendations in the acceptance review on
2026-12-15: certificate failures can be recorded per issuer attempted and
include failures before order creation; appropriately scoped read-only API
tokens belonging to administrators may read logs; security-event history is
excluded from portable configuration exports; and traffic-driven categories
are capped at 15,000 events each within the 50,000 total. Slice 3's explicit
add-to-list action remains separate. Architectural acceptance does not waive
release verification.

[Acceptance review](../specs/adr-0020-acceptance-review.md).

[../evidence/0020-security-events-and-node-access-logs.md](../evidence/0020-security-events-and-node-access-logs.md)
records slice 1 (security events) and slice 2 (access logs). The design is in
[../specs/security-events-and-access-logs.md](../specs/security-events-and-access-logs.md).
