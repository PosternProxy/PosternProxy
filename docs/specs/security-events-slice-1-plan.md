# Security events, slice 1: event pipeline and page

- **Spec:** [security-events-and-access-logs.md](security-events-and-access-logs.md)
  (Agreed). This plan delivers its first slice; access logs (slice 2) and
  add-to-access-list (slice 3) are separate.
- **ADR:** [0020](../adr/0020-security-events-and-node-access-logs.md), decisions
  1, 3, 4, 5 and 6. Dependent work waits for the owner to resolve it.
- **Criteria covered:** AC 1–10, AC 21 for event queries, AC 23 for event
  fields, and AC 24–25 for security events.
- **Status:** Built, not merged: held until slice 2 ships with it (owner,
  2026-12-14). Evidence:
  [../evidence/0020-security-events-and-node-access-logs.md](../evidence/0020-security-events-and-node-access-logs.md).

## Approach

Security events are one controller table fed by **sources**. Each source turns
its own input into validated events; storage, retention, attribution and the
page are shared.

| Source | Where it runs | Events |
|---|---|---|
| Node security log | Every server, the controller's own included, through one reader | Access-list refusal, rate-limit refusal, `self`-mode certificate attempts |
| WAF log | Unchanged pipeline | WAF match, also recorded as a security event |
| Sign-in handler | Controller | Failed sign-in |
| Agent hub | Controller | Agent disconnect and reconnect, summarized per minute |
| Certificate manager | Controller | Controller-run (`remote`-mode) certificate attempts |

**Telling refusals apart (AC 1–3).** An access-list refusal currently uses
`static_response` 403, which looks the same as an upstream 403. It becomes
Caddy's built-in `error` handler with status 403 and a fixed message naming the
access list by id. Caddy writes handler errors to the `http.log.error` logger
with the request's `client_ip`; the rate-limit module already returns its 429
through the same path; an upstream 403 is a normal response and is not logged
there. A new `security` log sink writes `http.log.error` (at DEBUG, where Caddy
logs 4xx errors) and the TLS issuance loggers to a capped file beside the WAF
log. The client still receives an empty 403. No custom Caddy module is added.
Increment 2 is a spike that proves this against the pinned Caddy before
anything depends on it.

**Parity (AC 24–25).** The controller's own server reads its security log with
the same reader and validation as an agent, and the result goes through the
same `Record` path that agent reports use. The page and API have no
server-specific branch.

## Increments

Each increment ends green on `go run ./scripts/check`. Acceptance tests for an
increment are written and seen to fail before its implementation.

1. **Security record.** Add the four spec threats to `docs/security.md`.
2. **Spike: refusal logging on pinned Caddy** (`integration` tag). An access
   list denial, a rate-limit rejection and an upstream 403 on one host; assert
   exactly one `http.log.error` line each for the first two with
   distinguishable messages and the trusted `client_ip`, none for the upstream
   403, and an empty 403 body to the client. If this fails, stop and bring the
   alternatives to the owner.
3. **Event model and store.** Migration for `security_events`; event
   validation and sanitization (category whitelist, field limits, path without
   query, secret-looking segments redacted, documentation-range test
   addresses); retention of 30 days or 50,000 rows with per-category limits;
   cursor listing with server, host, category, outcome and time filters.
   Covers AC 9, 10, 23.
4. **Protocol and hub.** New `security_report` message (batches of at most 100,
   behind configuration messages); the hub attributes to the authenticated
   server and drops records naming another server's host; the existing
   `waf_report` keeps working for older agents. Covers AC 9, and AC 7 by
   recording WAF matches as events on both paths.
5. **Caddy configuration.** `error` handler for access-list refusals, the
   `security` sink, and the agent and controller readers sharing one
   tail-offset implementation with the WAF log. Covers AC 1–3 and `self`-mode
   AC 6.
6. **Controller sources.** Failed sign-ins (email kept only for an existing
   account; never the password; same client address fail2ban sees), agent
   connection changes with per-minute summarization, controller-run
   certificate attempts (one event per attempt). Covers AC 4–6.
7. **API.** `GET /api/security-events`, admin only, refused for viewers, for
   tokens without admin scope and without a session; filters validated; cursor
   pagination. Covers AC 8, 21, 24–25.
8. **Page.** Security → Security Events, beside WAF Matches: filters, cursor
   paging, denial icon with text, empty, loading, offline and error states.
   Browser tests run each journey against the controller's own server and an
   edge (the e2e harness's synthetic agent).
9. **Evidence.** Requirement trace in the spec, ADR 0020 evidence record,
   CHANGELOG, user docs.

## Not in this slice

Access logs, live tail, masking, add-to-access-list, syslog. The soak extension
with logging on belongs to slice 2.
