# WAF security log

- **Status:** Implemented on `feature/waf-security-log`. This is the fast-follow
  named in [coraza-waf-mvp.md](coraza-waf-mvp.md). ADR 0016 is unchanged: the
  WAF stays off until an administrator enables it, and there is still no third
  engine mode, paranoia control, or per-host exclusion list.
- **Audience:** administrators. The page is admin-only. Matches are not copied
  into the admin audit log and are not part of a backup.

One page under Security lists recent Coraza rule matches from the local server
and from remote agents. The operator filters by server, then by proxy host.
Choosing a server limits the host filter to hosts on that server. A server
that has not reported shows no rows.

## What a row contains

Time, server, proxy host, rule ID, whether the engine logged or denied the
request, the request host, and the request path. The query string, headers,
client address, and matched snippet stay on the server that handled the
request.

The request host is taken from the Coraza transaction id. Generated config
sets `X-Posternproxy-Waf-Host` to `{http.request.host}` before the WAF handler
and removes that header before the origin sees the request. The handler's
`tx_id_req_header` copies the header into the transaction id, which appears on
every rule line. A value that is not a dotted hostname — a random id, a
single-label name, or a host with a port or brackets — is stored with a blank
domain. Those rows still appear when no host filter is selected.

Lines without a numeric rule id are ignored. That includes the blocking-mode
"WAF rule violation detected" line. A message that says "Access denied" is
stored as denied; every other rule line is stored as logged. Both the matched
rule and the anomaly-score rule are kept when both are logged.

## Collection

The file logger for `http.handlers.waf` is added only when some proxy host has
the WAF enabled. A config where every host leaves the WAF off stays
byte-identical, including the absence of a logging stanza. The default Caddy
log excludes that logger so the lines are not also written to stderr.

On a systemd install the file is `/var/log/posternproxy-waf/matches.log`. The
installer creates the directory mode `0770`, owner `caddy`, group
`posternproxy-certs`. Caddy's file writer would otherwise create the file mode
`0600`, which the controller cannot read, so the generated writer sets mode
`0644`. The directory is not world-traversable. The writer rolls at about 5 MB
and keeps one uncompressed file for a day. The controller and the agent need
the directory on their `ReadWritePaths` because each stores a tail offset in
`matches.log.pos` beside the log.

`POSTERNPROXY_WAF_LOG` overrides the path. When it is unset, the controller
uses the installer directory if that process can write it, and
`{data directory}/matches.log` otherwise. Remote config always names the
installer path; the agent rewrites the filename when its own path differs.
Paths that contain a quote, backslash, or newline are rejected. JSON uses
forward slashes.

The local controller tails the file for server 1. A remote agent tails its
file on the same connection loop that writes the WebSocket, and sends a
`waf_report`. The hub attributes the report to the authenticated server. The
offset advances only after the rows are stored, or after the WebSocket write
succeeds. A partial trailing line is read again later. A file shorter than
the stored offset is read from the start. One batch is at most 100 lines.

Rows are matched to a proxy host by server and request domain, compared
case-insensitively with that host's names. An unmatched domain is stored with
no proxy host. The table keeps the newest 1000 rows. Deleting a proxy host
clears the host link and keeps the row. Deleting a server removes its rows.

An install from before this page needs the log directory, or
`POSTERNPROXY_WAF_LOG`, before matches are collected. The controller does not
create `/var/log/posternproxy-waf` on its own.

A Windows service install uses a `waf` directory beside the service data,
writable by the Caddy service and by the controller or agent service, and sets
`POSTERNPROXY_WAF_LOG` on the service. Reinstalling an existing Windows
service adds that variable when it is missing.

## API and page

`GET /api/waf-events` is admin-only. Query parameters are `server_id`,
`proxy_host_id` (zero means all), `page`, and `limit` (default 50, maximum
100). The response is `{data, total, page, limit}`. A router built without
the service returns 503.

The page is `/waf-log`, labeled WAF Matches, in the Security section next to
Trusted Proxies. Audit Log stays under System.
