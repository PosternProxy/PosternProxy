# Security events, slice 2: access logs

- **Spec:** [security-events-and-access-logs.md](security-events-and-access-logs.md)
  (Agreed). Slice 1 (security events) is built and held until this slice ships
  with it (owner, 2026-12-14). Add-to-access-list (slice 3) is separate.
- **ADR:** [0020](../adr/0020-security-events-and-node-access-logs.md), decisions
  2, 3, 4 and 6. ADR 0004 (outbound-only agent) and 0008 (configuration
  revisions) apply unchanged.
- **Criteria covered:** AC 11–17, AC 22, AC 23 for access-log paths, AC 21 for
  log queries and live tail, and AC 24–25 for access logs.
- **Branch and checkout:** `feature/security-events-and-access-logs`, worktree
  `PosternProxy-security-events`, on top of slice 1 (`ded2b69`).
- **State:** I1–I9 delivered and verified on 2026-12-15, with the previously
  documented HTTPS refresh flake reproduced on the final browser rerun (see
  evidence). [Combined review](security-events-slices-1-2-review.md).
  The owner answered D1–D4, requested the upstream 403 label and accepted ADR
  0020. Follow-up work and final-candidate verification are tracked in
  [release readiness](security-events-release-readiness.md).

## Owner decisions

The spec and ADR left D1–D3 open. On 2026-12-15 the owner accepted all three
recommendations and added D4.

| # | Question | Decision | Affects |
|---|---|---|---|
| D4 | Is the access-log retention limit fixed? | No. Both parts of the limit, size and age, are set per server by an admin, for the controller's own server and every edge alike. 100 MB and 7 days are only the defaults for a new or upgraded server. Values are validated: size from 10 MB to 10 GB, age from 1 to 90 days. Out-of-range values are refused with a message naming the range. A change takes effect through the normal configuration revision, so rolling on that server follows the new values without a restart. | I3, I7 |
| D1–D3 | See below. | Accepted as recommended. | |

| # | Question | Recommendation (accepted) | Blocks |
|---|---|---|---|
| D1 | When masking is turned on, is the client address masked as Caddy **writes** the row, or as the server **reads** it for a page? | Mask when written. Only then does the node stop storing full addresses, which is the point of the opt-in. Rows written before the switch keep full addresses until they age out (at most the retention period, 7 days by default); the page says so. | I3, I7 |
| D2 | How does live tail reach the browser? | The browser polls the controller every two seconds with the cursor of the newest row it has, and each poll is an ordinary page query to the server. Nothing runs at the source between polls, so closing the view, losing the connection, or 10 minutes without a poll (AC 14) stops it with no agent-side session to clean up. The cost is up to two seconds of delay. The alternative, a streaming session held open on the agent, needs start/stop messages, idle timers and cleanup on both ends. | I6 |
| D3 | Do stream (layer 4) and TLS-passthrough hosts get access logs in this slice? | No. The spec allows only connection metadata for them; leave them out of slice 2 and show no access-log control on them. | I3, I7 |

## Approach

**One log per server, filtered by host.** Each server's Caddy writes one
access-log file for every host that has opted in, with Caddy's own size and age
rolling. One file means one quota per node across all hosts (AC 16) and one
reader. Hosts that have not opted in are not mapped to the logger, so a
configuration with logging off everywhere is unchanged (AC 11).

**Only the listed fields are written.** Caddy's filter encoder deletes request
headers and other fields, strips the query string from the URI, and records
the trusted `client_ip`, not the connection peer (AC 12). Write-time filters
redact all path segments of at least 20 characters; the shared reader also
applies slice 1's `secevent` redaction before rows leave the server (AC 23).
The pinned-Caddy tests inspect raw files as well as parsed rows.

**One request interface, two transports (AC 24–25).** A `LogSource` answers
"newest page for this host before or after this cursor". The controller's own
server answers with an in-process reader over its local file; an edge answers
over its agent connection with a new correlated request message, using the
hub's existing `SendAndWait`. The API, the page and the tests call the
interface and never branch on which server it is.

**Logging yields to configuration (AC 17, ADR decision 6).** At most two log
requests per server are outstanding. The hub gives them separate bounded
queue capacity, preserving control-message capacity, and both connection ends
handle queued control messages first. Saturation is refused or counted as a
dropped response, with counters in Access Logs. A page is capped at 500 rows
and 1 MiB, including when re-validating an edge's answer. The agent reads with
a fixed buffer and cancels pending answers when its connection ends.

**Older agents.** An agent too old to answer log requests is shown as
"Update this server's agent to view access logs", decided from the capability
it reports, not from a timeout or version string.

## Increments

Each increment ends green on `go run ./scripts/check`. Acceptance tests for an
increment are written in a separate context from the spec and seen to fail
before its implementation.

| ID | Outcome / criteria | Depends on | Verification / evidence | Status |
|---|---|---|---|---|
| I1 | Security record: confirm the access-log threats in `docs/security.md` §11 cover the read path, log volume and visitor data at rest, and add anything slice 2 adds (the log request message, the busy refusal). | none | Review against the spec's Security section. | verified |
| I2 | **Investigation: access-log encoder on the pinned Caddy** (`integration` tag). Question: can the pinned Caddy write one access log for opted-in hosts only, with only the AC 12 fields, no query string, the trusted `client_ip`, uncompressed size- and age-based rolling, and optional IP masking at write (for D1)? Exit: an integration test that passes, or a written finding with alternatives brought to the owner before I3. | none | `go test -tags integration ./internal/caddy/` with `POSTERNPROXY_TEST_CADDY` set: records hold exactly the AC 12 fields; a forged `X-Forwarded-For` from an untrusted peer is not the recorded address; a host without opt-in writes nothing; rolled files are plain text. | verified (findings below) |
| I3 | **Host setting and configuration.** Migration adding access logging (off by default) to proxy, redirect and parked hosts, and per-server retention and masking settings: retention size and age configurable by an admin per D4 (defaults 100 MB and 7 days, sizes 10 MB–10 GB, ages 1–90 days), masking off by default; models, services, validation; Caddy generation of the access-log sink and host mapping, following configuration revisions. Portable backup and the populated-upgrade test carry the new columns. AC 11, 16, 22 (setting), 25 (settings exist for every server). | I2, D1, D3 | Byte-identical generated configuration with logging off for every host, on the controller and an edge; sink parity between the two differs only in file path; retention and masking values reach the generated sink; a changed size or age on one server changes only that server's sink; values outside the D4 ranges are refused with a 400 naming the range; upgrade from the v0.2.0-beta schema keeps logging off and gives every server the default limits. | verified |
| I4 | **Shared reader.** Newest-first and oldest-first pages by host from the live file and rolled files, a cursor that survives rotation and truncation, fixed read buffer, row and byte caps, field re-validation, and path redaction. AC 13 (cursor across rotation), 17 (bounded memory), 23. | I2 | Unit tests over fixture files: paging across a roll, truncation mid-read, malformed and oversized lines skipped, other hosts' rows never returned, secret-looking segments redacted, memory bounded on a large file. | verified |
| I5 | **Protocol and transports.** New correlated log request and page messages; agent handler over I4; controller `LogSource` with the local and agent implementations; at most two outstanding requests per server; offline, busy and agent-too-old results. AC 13, 15, 17, 25. | I4 | Hub tests: the reply is attributed to the server asked, a reply naming another server's host is dropped, a third concurrent request is refused as busy, an offline server returns offline at once, configuration messages are delivered while log requests are outstanding; the local and agent sources return identical pages from identical files. | verified |
| I6 | **API and live tail.** `GET` access-log pages per host and per server, admin only; filters validated; the tail as defined by D2. AC 14, 15, 21, 24–25. | I5, D2 | Refused for a viewer session, a viewer's token and no session; invalid filters return 400 without internals; no write route; tail stops at the source on close, disconnect and 10 minutes idle; an offline edge returns the offline state, never stale rows as current. | verified |
| I7 | **Page.** Access logs on each proxy, redirect and parked host and a per-server view: paging, live tail, "Access logging is off for this host", offline, busy, agent-too-old, loading, empty and error states; the host toggle and the per-server retention size, age and masking settings (an out-of-range value shows the allowed range), with masking shown on both the access-log and security-events pages (AC 22). AC 13–15, 22, 24–25. | I3, I6, D1, D3 | Browser tests run each journey against the controller's own server and a real agent edge from the e2e harness; no server-specific wording or missing controls. | verified |
| I8 | **Soak with logging on.** Extend the control-plane soak with access logging on for the soak hosts and a live tail open. AC 17. | I7 | At least an 1800 s run passing every existing resource budget and the 15-second convergence; the owner decides whether to repeat the 8-hour run. | verified |
| I9 | **Evidence and docs.** Requirement trace rows for AC 11–17 and 22, ADR 0020 evidence entry, CHANGELOG (in Unreleased, beside slice 1), user docs for access logs, and a review of slices 1 and 2 together in a fresh context. | I1–I8 | Full check, full browser suite, and the soak result recorded with the revision they ran on. | verified; known HTTPS flake recorded |

Order: I1 and I2 first, in parallel; I4 can start once I2 confirms the file
format; I3 waits on I2; I5, I6 and I7 follow in order; I8 and
I9 close the slice. There are no cycles.

## I7 page contract

Agreed before I7's browser tests were written, so the tests and the page
build to the same surface. Wording is identical for the controller's own
server and edges (AC 24).

- **Where:** an admin-only page, Access Logs, at `/access-logs`, listed in the
  Security navigation beside Security Events. Viewers see no entry and are
  sent away from the address as from other admin pages.
  - `?server=<id>` shows a server's log; a Host filter (label "Host", first
    option "All hosts", then that server's domains) narrows it.
  - `?proxy_host=<id>`, `?redirection_host=<id>`, `?dead_host=<id>` show one
    host's log; the heading area names the host's first domain.
  - With no parameter the page shows the controller's own server. A Server
    filter (label "Server") switches servers.
  - Proxy, redirect and parked host lists have an "Access log" link per row
    for admins, absent on TLS-passthrough hosts; stream hosts have none.
- **Table:** columns Time, Host, Method, Path, Status, Duration, Bytes,
  Client; newest first. "Load older" appears while there is an older cursor
  and appends the next page.
- **Live tail:** a "Live tail" toggle button (`aria-pressed`). On, the page
  asks for rows after the newest one every 2 seconds and adds them at the
  top. It stops when switched off, when the page is left, and after 10
  minutes, with the notice "Live tail stopped after 10 minutes." It is
  switched off by any state other than ok.
- **States**, each a notice (`role="status"`) with no rows shown unless ok:
  - loading: placeholder rows, `aria-busy`, text "Loading access log…";
  - empty: "No access-log rows in this view.";
  - offline: "This server is offline. Its access log can be read when its
    agent reconnects.";
  - busy: "This server is answering other access-log requests. Try again in a
    moment." with a "Retry" button;
  - agent too old: "Update this server's agent to view access logs.";
  - unavailable: "This server did not answer in time." with "Retry";
  - request failed (HTTP error): `role="alert"`, "Failed to load the access
    log.";
  - host logging off (host views, `logging_enabled` false): "Access logging is
    off for this host. Rows written while it was on are still shown."
- **Masking (AC 22):** the access-log page always says "Client addresses:
  full" or "Client addresses: masked"; when masked it adds "Rows written
  before masking was turned on keep full addresses until they age out." The
  Security Events page, with a server chosen, says "Access logs on this
  server: client addresses full" or "…masked", and "Security events keep full
  client addresses."
- **Host setting:** the proxy, redirect and parked host forms have a checkbox
  "Keep an access log for this host". Saving a form keeps the current value
  (the forms send `access_log_enabled`). The proxy form hides it while TLS
  passthrough is on.
- **Server settings:** each server row on the Servers page has an "Access log
  settings" action opening a dialog with "Size limit (MB)" (hint "10–10240
  MB"), "Age limit (days)" (hint "1–90 days") and "Mask client addresses",
  and Save. An out-of-range value shows the server's message naming the
  range and saves nothing.

## Integration and safe intermediate states

- Until I7 lands, nothing in the UI exposes access logs, and the host setting
  defaults off, so an intermediate commit never shows an unfinished control.
- Persistent state changes only in I3's migration. It adds columns with safe
  defaults (logging off, masking off); recovery from a bad migration is the
  existing backup and restore path, and the populated-upgrade test covers it.
- Combined check points: after I5 (reader, protocol and both transports against
  real files), after I7 (every journey on the controller and an edge), and
  after I8 (the soak). Individual green increments do not establish that the
  combination works.
- Slices 1 and 2 merge together in one PR after I9. Before opening it, rebase
  on master and check that the changelog entries are still under Unreleased.

## Not in this slice

Add-to-access-list (slice 3), syslog, log export, text search, stream and
passthrough hosts (D3), and controller or agent runtime logs.

## Resume here

- **Next action:** human review of slices 1 and 2 together. Agents do not open
  the PR. Before merging, refresh
  against master if it has advanced and keep the changelog under Unreleased.
  ADR 0020 is accepted; final-candidate verification is tracked in the release
  readiness spec. The agreed soak criterion is 1800 seconds.
- **Working revision:** `afbffbd` plus the I9 review fixes documented in
  [the combined review](security-events-slices-1-2-review.md).
- **Run so far:** I1–I8 and I9 documentation, review, regression fixes,
  pinned-Caddy integration suite and all 67 browser tests. A 2-second tail
  uses 30 of the default 120 API requests per minute per client address;
  this is documented in the user guide.

## Evidence

Record red and green results per increment here with the revision they ran on.

- **I1, 2026-12-15, on `f2d916e`:** `docs/security.md` §11 checked against the
  spec's Security section. Already covered: forged events, visitor data at
  rest, log volume, the read path. Added: the agent log request and its
  attribution, the busy refusal and page caps, the field list and masking at
  write, keeping access records out of the journal, the denylist nature of
  Caddy's filter, and two residuals (rows written before masking was turned
  on; admin-raised retention).
- **I2, 2026-12-15, on `f2d916e`:** `internal/caddy/access_log_acceptance_test.go`
  (`TestPinnedCaddyAccessLogEncoder`, `integration` tag) against Caddy
  v2.11.9 built from `internal/caddybuild/build.sh` on Windows. Red first on
  the default writer: the rolled file was `access-…-size.log.gz`. Green 3/3
  after setting `roll_compression: none`. CI runs it on Linux with the other
  integration tests. A sample record:
  `{"level":"info","ts":…,"logger":"http.log.access.access","msg":"handled request","request":{"client_ip":"203.0.113.10","method":"GET","host":"logged.example.test","uri":"/page"},"duration":0,"size":9,"status":200}`.
- **I4, 2026-12-15, on `da7cce4` plus the I3/I4 change set:** acceptance tests
  written in a separate context from the implementation
  (`internal/accesslog/read_test.go`, `read_fields_test.go`, 19 tests). Red:
  19 of 19 failed against the stubbed `Read`. Green: 19 of 19, repeated 5
  times on Windows. The race detector needs cgo, which is not available
  locally; CI runs the suite with `-race` on Linux. The 40 MiB test keeps one
  `Read` under 8 MiB of total allocation.
- **I3, same revision:** acceptance tests written in a separate context
  (`internal/caddy/access_log_config_test.go`,
  `internal/services/access_log_{settings,sync,backup,upgrade}_test.go`,
  `internal/api/access_log_settings_test.go`; two route entries added to
  `route_auth_test.go`). Red: 28 failed against the stubs; the two guards for
  "nothing changes while no host opts in" already passed. Green: all of them.
  On the pinned Caddy (`integration` tag), `TestPinnedCaddyGeneratedAccessLog`
  runs the generator's own configuration: exact and wildcard domains are
  logged, an unmapped host is not, an IPv6 address is masked to /48, no header
  or query reaches the file, and `accesslog.Read` parses what Caddy wrote.
  `TestPinnedCaddyAccessLogRollsByAge` shows `roll_interval` rolling a quiet
  log (`access-…-time.log`). The whole `internal/caddy` integration suite
  passes.
- **Full check, same revision:** `go run ./scripts/check` passed: 473 tests,
  468 passed, 0 failed, 5 skipped. `BuildFullConfig` first failed gocyclo
  (25); the access-log step moved into `buildLogging`.
- **I5, 2026-12-15:** acceptance tests written in a separate context
  (`internal/accesslog/source_test.go`, `internal/agent/access_log_hub_test.go`,
  `cmd/posternproxy-agent/access_log_test.go`,
  `internal/services/access_logs_test.go`, `access_logs_parity_test.go`; 27
  tests). Red: 26 failed against the stubs; the remaining one checks only that
  bad rows are refused. Green: all 27, repeated 5 times. Full check: 500
  tests, 495 passed, 0 failed, 5 skipped.
- **Secret scan, 2026-12-15:** gitleaks scans commits only, so a placeholder
  token committed in `4c088de` (`read_fields_test.go`) passed the I3/I4 check
  and was pushed. The test now builds it at run time, and the finding is
  listed in `.gitleaksignore` as earlier placeholders are. From now on the
  scan runs again after committing and before pushing.
- **I6, 2026-12-15:** acceptance tests written in a separate context
  (`internal/services/access_log_view_test.go`,
  `internal/api/access_logs_test.go`, `access_logs_refusal_test.go`, and four
  routes declared admin-only in `route_auth_test.go`; 20 tests). Red: 19
  failed against the stubs; the remaining one checks only that no write
  route exists. Green: all 20, repeated 3 times. Full check: 520 tests, 515
  passed, 0 failed, 5 skipped.
- **I7, 2026-12-15:** the page contract above was written first; browser
  tests were then written in a separate context
  (`frontend/e2e/access-logs.spec.ts`, `access-log-states.spec.ts`,
  `access-log-settings.spec.ts`, helpers in `access-log-fixtures.ts`, and the
  edge helpers moved to `servers.ts`; 16 tests, each journey on the
  controller's own server and a real agent edge). Red: 15 failed on the
  missing page and controls; the remaining one (viewer refused) passed
  because there was no page to leak. First green run: 8 failed. Two were the
  page (the loading notice lacked `role="status"`; the edge's server name had
  no element of its own to find). Five were test mistakes fixed without
  changing what they check (inexact "Retry" and "Access log" matches, a path
  pattern running into the next cell, a path reused between the two steps,
  a host named `offline-…` that matched the Security Events "offline"
  check). The suite then passed, but the whole browser run failed two older
  specs: edges with hosts could not be deleted, so offline edges piled up.
  The shared edge cleanup now removes the edge's hosts and fails if the
  server is not deleted. Final: whole browser suite 66 passed, HTTPS project
  1 passed; full check 520 tests, 515 passed, 0 failed, 5 skipped.
- **I8, 2026-12-15 (Windows, local):** the control-plane soak now runs with
  access logging on. UI-created hosts tick the new checkbox, and the
  standing hosts set it through the API. Each of the 4 agents reads its own
  access log, which a writer fills at 40 lines a second for the whole run,
  also while the agent is down. A separate browser session keeps live tail
  open on the first agent and switches it back on after churn or the
  10-minute stop. Its HTTP, transport and browser errors fail the run like
  the main page's.
  - The first short run found the proxy form's basic view had no access-log
    checkbox, only its advanced Details tab. Both now have it, and one I7
    test now opens advanced mode before using the tabs.
  - 1800 s run: passed in 1826 s with 60 cycles, a controller restart at
    617 s, and 15 expired-token refreshes. The main page had 0 browser, HTTP
    and transport errors. Every cycle converged within 15 s, including those
    with access-log reads in flight.
  - Live tail made 735 requests: 724 ok and 11 offline (agent churn). It
    showed 65,422 new rows and was switched back on 13 times. Each agent
    wrote about 70,500 lines.
  - Growth was within every budget: live memory −2.0 MiB (slope enforced,
    negative); handles +24 (slope 0.42 per cycle against 0.5); page heap
    +1.1 MiB; DOM −19. The RSS slope is reported only (37 samples of 60
    needed).
  - The run's summary also listed one 404 for server 2's access log. It
    came from cleanup deleting the agent servers before the tail page
    closed, after the checks had passed. The tail now closes first; a
    180 s run confirmed a clean summary.
  - After the change: the whole browser suite passed (66), and the full
    check passed (515 passed, 0 failed, 5 skipped).

## Decisions made while building

Findings from I2 that I3 and I4 must follow:

- **Host mapping:** each HTTP server gets
  `logs: {logger_names: {<host>: ["access"]}, skip_unmapped_hosts: true}` for
  opted-in hosts only. A server with no opted-in host gets no `logs` block,
  which keeps AC 11's byte-identical configuration. I3 must check wildcard
  domain names in `logger_names`; the trial used exact hosts only.
- **Fields:** the filter encoder deletes `request>remote_ip`,
  `request>remote_port`, `request>proto`, `request>headers`, `request>tls`,
  `bytes_read`, `user_id` and `resp_headers`, and strips the query with
  `regexp` `\?.*$` on `request>uri`. That is a denylist, so I3's generated-config
  integration test keeps the trial's allowlist assertion; a Caddy upgrade
  that adds a field then fails CI instead of being written to disk.
- **Trusted address:** `client_ip` follows the server's trusted-proxy policy;
  a forged `X-Forwarded-For` from an untrusted peer is recorded as the peer.
- **Masking at write (D1):** `ip_mask` on `request>client_ip` works
  (`203.0.113.10` becomes `203.0.113.0` with `ipv4_cidr: 24`). The trial used
  /24 for IPv4 and /48 for IPv6; I3 fixes those prefixes and tests IPv6.
- **Journal:** `logging.logs.default.exclude: ["http.log.access"]` keeps
  access records out of Caddy's default log. Only emitted when some host has
  logging on.
- **Rolling:** Caddy gzips rolled files unless `roll_compression: none`.
  Size bounds the total at `roll_size_mb × (roll_keep + 1)`, so I3 derives
  roll size and count from the server's size limit (D4). `roll_keep_days`
  removes only rolled files, so a quiet host's live file could hold rows older
  than the age limit; the pinned Caddy accepts `roll_interval`, and I3 should
  set it (for example one day) and prove age-based rolling with a short
  interval in its integration test. The reader (I4) also skips rows older
  than the age limit.

Made in I3 and I4:

- **Logger name:** hosts map to `posternproxy`, so Caddy logs them as
  `http.log.access.posternproxy` (`accesslog.LoggerName`).
- **Limits to Caddy:** `roll_keep` 9 and `roll_size_mb` = size limit ÷ 10, so
  the live file plus the rolled files stay within the limit; `roll_interval`
  24h; `roll_keep_days` = the age limit. Masking is /24 for IPv4 and /48 for
  IPv6. The settings route (`GET`/`PUT /api/servers/{id}/access-log-settings`,
  admin only) was added in I3 so the range check has a caller; no page uses
  it until I7.
- **Passthrough:** a TLS-passthrough proxy host cannot turn on access
  logging, through the API or a restored backup.
- **Cursor:** a cursor names a file by a hash of its first line, so it
  survives Caddy renaming the live file. It carries a byte offset, the time of
  the boundary row (used only when the file is gone) and check digits;
  anything else is refused as invalid. Rolled files are ordered by the time
  in their names.
- **Bounded work:** one 1 MiB read buffer per request, at most 32 MiB of log
  examined per page (a page that stops early carries a cursor to continue),
  lines over 256 KiB skipped, and a cheap byte match on logger and host
  before decoding. Paths are kept up to 4 KiB after redaction; slice 1's
  512-byte event limit is unchanged.

Made in I5:

- **Agent too old is a capability, not a version.** The plan said to decide
  from the reported agent version. Instead the agent's status lists
  `access_log` in a new optional `capabilities` field, and the hub keeps the
  latest list per connection. Older agents send none and are shown as too
  old; development builds with no release version still work. Nothing is
  ever sent to an agent without the capability, so an old agent never sees
  an unknown message.
- **Messages:** `access_log_request` (hosts, cursor, limit and the server's
  age limit; never a path) and `access_log_page` (rows, cursors, a fixed
  error code). A reply reaches only the waiter for the authenticated server
  that was asked.
- **Agent side:** requests are answered off the message loop, at most two at
  once (more are answered busy), and the loop writes the answer, so writes
  stay serial and configuration is never queued behind a read.
- **Controller side:** at most two requests per server for both the
  controller's own server and edges; offline and too-old are answered before
  anything is sent. An edge's rows are re-validated and rows for hosts that
  were not asked for are dropped. Its cursors are passed on as opaque values
  (at most 128 characters from a fixed set) and checked by the edge when they
  return.
- **Hosts:** a request names exact domains or `*.` wildcards; with none, every
  domain on the server is asked for, and a domain that is not on the server
  is refused.

Made in I6:

- **Routes:** `GET /api/servers/{id}/access-logs` (optional `host`, one domain
  on that server) and `GET /api/{proxy,redirection,dead}-hosts/{id}/access-logs`,
  each with `before` or `after` and `limit` (1–500). All admin only; stream
  hosts have none (D3). Live tail is the same route with `after=<newer>`.
- **Answer:** `state` is `ok`, `offline`, `busy`, `agent_too_old` or
  `unavailable` with HTTP 200; only `ok` carries rows. Bad input is 400 with
  a fixed message (`invalid limit`, `invalid cursor`, `invalid query`,
  `invalid host`); unknown ids are 404; a passthrough host is 400. The answer
  carries the server's masking setting, and host views carry the host's
  logging setting, so rows written before logging was turned off still show.
- **Host views** ask only for that host's own domains on the server it is on.

Made in I7:

- **One page** at `/access-logs` for servers and hosts, as the contract above
  says. Paging and live tail live in `useAccessLog`, so the page only picks
  the source. Pages hold 100 rows.
- **Live tail** shows nothing stale: any state other than ok switches it off
  and clears the rows. Its 10-minute stop counts from when it was switched
  on.
- **Host forms** now send `access_log_enabled`, so saving a host keeps its
  setting; a passthrough proxy host always sends false (D3).
- **Security Events** shows the chosen server's access-log masking state;
  it reads the admin-only settings route, as the page is admin only.

## Progress notes

- 2026-12-14: plan written from the agreed spec, ADR 0020 and the slice 1 code
  (`internal/logtail`, `internal/agent/hub.go` `SendAndWait`, the shared 64-slot
  send queue and 4 MiB message limit, `internal/caddy/security_log.go`).
- 2026-12-15: owner accepted D1–D3 as recommended and decided D4 (retention
  size and age configurable per server); I3, I6 and I7 unblocked.
- 2026-12-15: I1 and I2 verified; findings recorded under "Decisions made
  while building". No change to the approach.
- 2026-12-15: I3 and I4 verified (evidence above). The populated-upgrade
  check for the new columns lives in `internal/services`, beside the
  settings it reads.
- 2026-12-15: I5 verified (evidence above).
- 2026-12-15: I6 verified (evidence above).
- 2026-12-15: I7 verified (evidence above).
- 2026-12-15: I8 verified (evidence above).
- 2026-12-15: resumed at `afbffbd`. I9 docs had been committed but the plan
  still pointed at I9. Combined review found and fixed disk sanitization and
  lost refusal events when access logging is on. Owner requested and received
  the missing upstream 403 label. Pinned-Caddy integration suite passed
  (7.742s); browser suite passed all 67 tests (2.8m), on `afbffbd` plus the
  I9 review fixes. The browser harness was built before the final Go-only
  named-logger fix; real-Caddy integration covers that combination.
- Final `go run ./scripts/check` on the complete I9 code and test changes:
  all checks passed in 1m10s; 522 tests, 517 passed, 0 failed, 5 skipped.
- Final browser rerun on the complete I9 code and tests: 66 passed, one
  failure in `https.spec.ts` (refresh returned 401 rather than 201), the same
  flake documented on the beta rebase. All access-log and security-event
  journeys passed. The HTTPS project then passed 3/3 in isolation (9.1s).
  The earlier full run passed 67/67; the final full run is not reported as
  green. No unrelated authentication change was made.
