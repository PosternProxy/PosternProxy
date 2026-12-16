# Security events and access logs

- **Size:** large. Several modules (agent protocol, Caddy config, services, API,
  UI), a new stored event model, and the authentication and access-control
  boundary.
- **Zone:** red (authentication, access-list changes, client addresses). No
  `docs/risk-zones.md` exists yet; classified by the rule that auth and access
  control are red.
- **ADRs:** applies 0001, 0004, 0007, 0008, 0015, 0016, 0017 and accepted
  [0020](../adr/0020-security-events-and-node-access-logs.md).
- **Security requirements:** `docs/security.md` gains a log surface: visitor
  data at rest on every node, agent-supplied records crossing into the
  controller, and a log-driven access-list action. Update its threats before
  implementation (see Security).
- **Status:** Agreed; slices 1 (security events) and 2 (access logs) built and
  merged on 2026-12-15 for v0.2.1-beta; slice 3 (add to access list) not built. The owner decided on
  2026-12-14 to hold slice 1 until slice 2 was built, so both ship in one
  release.
- **Agreed by:** the owner, in conversation on 2026-12-11: scope is issue #2
  without syslog forwarding; full client addresses by default; controller and
  edge parity; and the remaining defaults ("Accept defaults"). ADR 0020 is
  Accepted by the owner on 2026-12-15; release verification is recorded in
  [security-events-release-readiness.md](security-events-release-readiness.md).
- **Tracks:** GitHub issue #2.

## Why

Administrators cannot see who was refused, which sign-ins failed, why a
certificate did not renew, or what traffic a host received, unless they shell
into each server. Remote servers make this worse: their Caddy and agent logs
stay in each machine's journal. The WAF Matches page already brings one kind of
security record from every server into the controller, and this generalizes it.

## Discovery and experience

Facts from the current code:

- Successful sign-ins are written to the audit log
  (`internal/api/handlers/auth.go`). Failed sign-ins appear only as JSON lines in
  the controller log, which fail2ban reads; they are not visible in the UI.
- Access-list denials are a plain `static_response` 403
  (`internal/caddy/routes.go`), indistinguishable from an upstream 403.
  Rate-limit rejections are 429 from the `rate_limit` handler.
- The hub already calls `onConnect` when an agent connects. Disconnects are not
  recorded as events.
- WAF matches use a pipeline worth reusing: Caddy writes a file logger, the
  controller tails its own file, and agents send `waf_report` batches of at most
  100 over the existing WebSocket. The offset advances only after storage or a
  successful write, the hub attributes reports to the authenticated server, the
  controller re-validates every record, and the table keeps the newest 1000 rows
  (`docs/specs/waf-security-log.md`).
- Certificates come from two places since the distributed certificate manager
  (ADR 0017, #46): servers in `remote` validation mode get certificates from
  orders the controller runs (`internal/services/cert_manager*.go`), which
  records retries and `renewal_pending`; servers in `self` mode let their own
  Caddy obtain certificates, which shows only in that Caddy's `tls` log.

**Server parity (owner requirement).** To an administrator, the controller's
own server and every edge server behave identically: the same pages, lists,
filters, fields, pagination, live tail, retention, settings and actions,
reached the same way. Whatever mechanism an edge needs (for example fetching
pages on request) is the mechanism the controller's own server uses too, so no
capability exists for one and not the other. The only visible difference is
availability: a disconnected edge is shown as offline, in the same way the
Servers page already shows it. This follows `remote-server-status-parity.md`.

Proposed experience:

- **Security events page** (admin only) under Security, beside WAF Matches. One
  list of events from all servers, newest first, with filters for server, host,
  category, outcome and time, and cursor pagination. Each row shows time, server,
  host, category, outcome, full client address, and a short reason.
  Denials are marked with an icon and text, not colour alone.
- **Access logs** on each proxy, redirect and parked host's detail view and on a
  per-server view: filtered pages fetched on request from the server that
  handled the traffic, plus a live tail that runs only while open. The
  controller's own server is listed and queried exactly like an edge server.
- **Add to access list** from a denied event or access-log row with a complete,
  trusted client address: choose list and allow or deny, review conflicts and
  affected hosts, then save through the normal access-list workflow.
- Empty, loading, offline and error states say what happened: "No events in
  this range", "Server offline: stored events are shown; access logs are
  available when it reconnects", "Access logging is off for this host".

## Out of scope

- Syslog, SIEM or any other external forwarding (deferred by the owner).
- Request bodies, headers, query strings, cookies or TLS secrets in any record.
- Stream (layer 4) and TLS-passthrough hosts beyond connection metadata Caddy
  actually has; no HTTP method, path or status is claimed for them.
- Automatic blocking or any change triggered by a log record without an admin
  saving it.
- Controller and agent runtime logs in the UI; they stay in the system journal.
- Log export, search across message text, and dashboards or charts.

## Change from current behavior

- **Added:** security events from the controller and every agent, stored at the
  controller with limits; per-host access logging (off by default) kept on each
  server; on-demand and live access-log viewing over the agent connection; the
  add-to-access-list action.
- **Changed:** access-list and rate-limit refusals become identifiable as such in
  Caddy's records. WAF matches appear on the security events page too, and the WAF
  Matches page keeps working.
- **Preserved:** outbound-only agents (ADR 0004) and no inbound or SSH path for
  logs; configuration delivery and its timing; the audit log as the record of
  admin actions; fail2ban's input format; the WAF stays off unless enabled
  (ADR 0016); a configuration with access logging off for every host has no
  access-log stanza.

## Acceptance criteria

### Security events

1. **Given** an access list denies a client on a remote server **when** the
   client requests that host **then** within 30 seconds of the agent being
   connected, the security events page shows one event with time, server, host,
   client address, "Access list" as the reason and the list name.
2. **Given** an upstream itself returns 403 **when** the request completes
   **then** no access-list denial event is recorded, and an access-log row (if
   logging is on) shows 403 with reason "Upstream".
3. **Given** a host's rate limit rejects a request **then** the event says "Rate
   limit", not "Access list".
4. **Given** someone submits wrong credentials **when** sign-in fails **then** an
   event records time, the client address used by fail2ban, the submitted email
   only if it matches an existing account (otherwise "unknown account"), and
   never the password. Successful sign-ins stay in the audit log only.
   Sign-in failing at any step counts, including management MFA and OIDC added
   after this spec was agreed: a password attempt on an OIDC-only account, a
   wrong MFA or recovery code, and a rejected OIDC callback. An unreachable
   OIDC provider is not recorded.
5. **Given** a remote agent disconnects or reconnects **then** an event records
   it with the server and time; a flapping agent does not produce more than one
   event per server per minute (counts are summarized).
6. **Given** a certificate attempt fails or succeeds on any server **then** an
   event records host, domain, outcome and a sanitized reason, distinct from the
   serving-certificate probe status. Controller-run orders (`remote` mode)
   record events at the controller; `self`-mode servers report their Caddy's
   certificate attempts through the agent. Retries following the existing
   backoff produce one event per attempt, not per poll.
7. **Given** a WAF match **then** it appears both on WAF Matches (unchanged) and
   as a security event.
8. **Given** a remote server is offline **then** its previously received events
   remain visible, marked with their source server and time.
9. **Given** an agent sends an event that fails validation (unknown category,
   oversized field, a host or server it does not own, a path with a query string)
   **then** the controller stores nothing from that record and keeps the rest of
   the batch.
10. **Given** event retention is full **then** the oldest events are removed
    first, and the category limits hold.

### Access logs

11. **Given** access logging is off for a host (the default) **then** the
    generated Caddy configuration is unchanged from today.
12. **Given** access logging is on **when** requests reach the host on its server
    **then** each record has time, host, method, path without query string,
    status, duration, bytes, and the full trusted client address, and nothing
    else from the request.
13. **Given** an admin opens any host's access log, on the controller's own
    server or an edge **then** the newest page arrives on request from the
    server that handled the traffic (an edge answers over its agent
    connection, with no inbound port or SSH); older pages follow by cursor,
    including across file rotation.
14. **Given** a live tail is open on any server **then** new records stream in
    bounded batches; closing the view, losing the connection, or 10 minutes
    idle stops it at the source.
15. **Given** an edge server is offline **then** its access-log view says the
    server is offline, as the Servers page does, and shows nothing stale as
    current.
16. **Given** a node's access logs reach its size or age limit (defaults 100 MB
    and 7 days; an admin can change both per server, owner decision
    2026-12-15) **then** the oldest data is removed across all hosts on that
    node, not per host.
17. **Given** heavy logging or a slow controller **then** configuration pushes
    and proxied traffic are not delayed beyond today's 15-second convergence, and
    agent memory for logging stays within a fixed bound.

### Add to access list

18. **Given** a denied event with a complete client address from the trusted
    client-IP policy **when** an admin chooses a list and allow or deny, reviews
    and saves **then** the rule is added through the normal access-list workflow
    with queued, applied or failed status, and the audit log records the admin,
    source event and server, list, rule, and before/after state.
19. **Given** the address is masked, missing, or came from an untrusted forwarded
    header **then** the action is unavailable and says why.
20. **Given** the address already exists in that list, or conflicts with an
    existing rule **then** the review shows it and explains that an allow rule
    does not override an explicit deny.
21. **Given** a viewer, an API token without admin scope, or a request without a
    valid CSRF token **when** they try the action, any log query or live tail
    **then** it is refused and nothing changes.

### Privacy

22. **Given** default settings **then** access-log rows and security events
    keep the full trusted client address, for incident investigation. **Given**
    an operator turns on masking for access logs (an opt-in for deployments
    with data-minimization obligations) **then** access-log rows show the
    masked form, security events still keep full addresses, and the setting
    is visible on both pages.
23. **Given** a path segment or message that looks like a secret (tokens,
    keys, long random identifiers in configured patterns) **then** it is
    redacted before it is written or sent.

### Server parity

24. **Given** the same host configuration on the controller's own server and
    on an edge server **when** an admin opens security events or access logs
    for each **then** they see the same lists, columns, filters, pagination,
    live tail, empty and error states, settings and actions, with no
    server-specific wording or missing controls.
25. **Given** any access-log or security-event capability (query, live tail,
    retention setting, masking opt-in, add to access list) **then** it exists
    for the controller's own server and for edge servers alike, through the
    same API and the same request flow; tests run each journey against both.

## Verification boundaries

- **Unit:** event validation and sanitization, retention, rate summarization,
  cursor handling across rotation and truncation, IP masking, conflict
  detection.
- **Integration with real pinned Caddy** (`integration` tag): access-list,
  rate-limit and upstream 403 are told apart (AC 1–3); access-log records
  contain only the listed fields (AC 12); configuration is byte-identical with
  logging off (AC 11).
- **Agent protocol:** hub tests for batching, attribution, refusal of foreign
  hosts, backpressure and live-tail cancellation (AC 9, 13–15, 17).
- **Browser suite:** security events page, filters, empty/offline/error
  states, add-to-access-list journey and refusals (AC 18–21), each run against
  the controller's own server and an edge server (AC 24–25).
- **Soak:** extend the control-plane soak with logging on and a live tail open;
  the existing resource budgets and 15-second convergence must hold (AC 17).
- **Abuse:** forged `X-Forwarded-For`, masked addresses, oversized and
  malformed agent records, cross-server host IDs, viewer and token-scope access.
- No test uses real visitor data; all addresses are documentation ranges.

## Security

Threats to add to `docs/security.md`:

- A compromised agent submits forged events (for another server, or crafted to
  bait an admin into allowing an attacker's address). Mitigation: attribute by
  authenticated server only, validate every field, never act on events
  automatically, show the source server in the review.
- Visitor addresses and paths are personal data at rest on every node and at
  the controller. Mitigation: access logging off by default per host, bounded
  retention, admin-only viewing, optional masking for access logs, no
  query strings or headers.
- Log volume as a denial-of-service lever on small nodes or the controller.
  Mitigation: fixed queues, per-node quota, rate summarization, drop counters.
- Log viewing as a new read path. Mitigation: admin only, constrained filters,
  no filesystem paths or arbitrary journal access in the API.

## Requirement trace

| Requirement | Criterion | Tests | Implementation revision | Verification evidence |
|---|---|---|---|---|
| #2 TLS events | AC 6, 8 | `internal/services/security_event_sources_test.go`, `internal/seclog/log_test.go`, `frontend/e2e/security-events.spec.ts` | slice 1, rebased on `v0.2.0-beta` | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| #2 access logs: configuration | AC 11, 12, 16 | `internal/caddy/access_log_config_test.go`, `access_log_acceptance_test.go` and `access_log_generated_acceptance_test.go` (integration, pinned Caddy), `internal/services/access_log_sync_test.go` | slice 2, `aa56bfc` | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| #2 access logs: reading and paging | AC 13, 23 | `internal/accesslog/read_test.go`, `read_fields_test.go`, `source_test.go` | slice 2, `aa56bfc` | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| #2 access logs: transport, tail, offline | AC 13–15, 17 | `internal/agent/access_log_hub_test.go`, `cmd/posternproxy-agent/access_log_test.go`, `internal/services/access_logs_test.go`, `access_log_view_test.go`, `internal/api/access_logs_test.go`, `frontend/e2e/access-log*.spec.ts`, control-plane soak (I8) | slice 2, `aa56bfc` | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| #2 denials, access-log half | AC 2 ("shows 403 with reason 'Upstream'") | `internal/caddy/access_log_generated_acceptance_test.go`, `security_log_generated_acceptance_test.go`, `internal/accesslog/reason_test.go`, `frontend/e2e/access-logs.spec.ts` | I9 review fixes after `afbffbd` | [combined review](security-events-slices-1-2-review.md) |
| #2 denials | AC 1–3 | `internal/caddy/security_log_*acceptance_test.go` (integration), `internal/caddy/security_log_test.go` | slice 1 | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| #2 denials | AC 18–21 | not written yet | not built yet | pending (slice 3; AC 21 query filters done in slice 1) |
| #2 safeguards | AC 9, 10, 23 | `internal/secevent/event_test.go`, `internal/services/security_events_test.go`, `internal/agent/security_report_test.go` | slice 1 | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| #2 safeguards: privacy before disk | AC 23 | `internal/caddy/access_log_generated_acceptance_test.go`, `security_log_generated_acceptance_test.go` inspect raw files | I9 review fixes after `afbffbd` | [combined review](security-events-slices-1-2-review.md) |
| #2 safeguards | AC 21 (access logs), AC 22 | `internal/api/access_logs_refusal_test.go`, `route_auth_test.go`, `internal/caddy/access_log_*` (masking at write), `frontend/e2e/access-log-settings.spec.ts` | slice 2, `aa56bfc` | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| Owner: controller and edge parity | AC 24, 25 | `internal/services/security_event_sources_test.go`, `internal/api/security_events_test.go`, `frontend/e2e/security-events.spec.ts`; for access logs `internal/services/access_logs_parity_test.go`, `access_log_view_test.go`, `internal/caddy/access_log_config_test.go`, `frontend/e2e/access-log*.spec.ts` | slices 1 and 2 | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |
| Owner: security events from agents | AC 1, 4, 5, 7–10 | `internal/services/*security*_test.go`, `internal/api/security_events_test.go`, `frontend/e2e/security-events.spec.ts` | slice 1 | [evidence](../evidence/0020-security-events-and-node-access-logs.md) |

## Resolved questions

Accepted by the owner as proposed ("Accept defaults").

- **Event retention at the controller:** 30 days or 50,000 events, whichever
  comes first. WAF matches keep their own 1000-row table as today.
- **Failed sign-in email:** recorded only when it matches an existing account,
  so typos and other people's addresses are not stored.
- **Delivery order:** (1) security event pipeline and page, (2) access logs,
  (3) add to access list. The owner subsequently chose to ship slices 1 and 2
  together; slice 3 remains separate.
- **Client addresses:** full trusted addresses by default; masking of access
  logs is an operator opt-in (owner: client IPs are critical for incident
  investigation).
- **Server parity:** the controller's own server and edges behave identically
  (owner requirement; see Discovery and experience).
- **Syslog forwarding:** deferred by the owner.

## Decisions this touches

- ADR 0004 (outbound-only agent): preserved; logs travel only on the agent's
  own connection.
- ADR 0008 (configuration reconciliation): logging changes are configuration
  changes and follow the same revisions.
- ADR 0015 (access-list peer match): the add action must respect client versus
  peer matching.
- ADR 0016 (Coraza WAF): WAF events reuse its log pipeline.
- ADR 0017 (distributed certificate issuance): controller-run orders are a
  certificate event source.
- Accepted ADR 0020: where events and access logs live, and their limits.
