---
title: Access Logs
weight: 78
---

# Access Logs

**Security → Access Logs** shows the requests a server handled for the hosts
that keep an access log. The controller's own server and each remote server
look and behave the same here; the only difference is that a remote server can
be offline. Only administrators can open the page or call its API.

Access logs stay on the server that handled the traffic. The controller stores
no access-log rows: it asks the server for a page when you open the log, and a
remote server answers over its agent's existing connection, with no inbound
port or SSH.

## Turning access logging on

Access logging is off for every host until you turn it on. Open a proxy,
redirect or parked host and tick **Keep an access log for this host**, then
save. A host with logging off adds nothing to the server's configuration.

TLS-passthrough proxy hosts and stream hosts have no access log: their traffic
is never decrypted, so there is no request to record.

## What a row holds

Each row has the time, host, method, path, status, duration, response size in
bytes and client address, and nothing else from the request. The path is kept
without its query string, and path segments that look like tokens or keys are
replaced with `[redacted]`. The client address is the one the server's
[trusted proxies]({{< relref "/trusted-proxies" >}}) setting trusts, the same
address access lists match.

An upstream's own 403 response shows **Upstream** beside its status. A refusal
from an access list has no Upstream label.

Before writing to disk, Caddy removes query strings and redacts every path
segment of 20 or more characters. This conservative rule also hides long word
slugs. The reader applies additional token detection before returning rows.

## Opening a log

- From a host list, choose **Access log** on the host's row to see that host's
  requests.
- From **Security → Access Logs**, choose a server to see every host on it,
  and narrow it to one host with **Host**.

The newest requests come first; **Load older** fetches the next older page,
across the server's rolled files. A host whose logging was turned off still
shows the rows it wrote while it was on, and the page says logging is off.

**Live tail** adds new requests at the top as they arrive, checking every two
seconds. It stops when you switch it off, leave the page, the server stops
answering, or after 10 minutes; switch it on again to continue. Each check is
an ordinary API request, so an open tail uses 30 of a client address's API
requests a minute (`POSTERNPROXY_API_RATE_LIMIT`, 120 by default).

When the server cannot answer, the page shows no rows and says why:

If log transport becomes saturated, the page also shows counts of refused
requests and dropped responses. Refused requests can be retried; a dropped
response requires a new page request. Requests refused by the controller's
concurrency limit are counted until it restarts. Transport queue counts are
for the current agent connection and reset on reconnect; the agent reports
its counts with its heartbeat, so they can lag by up to 30 seconds. The
controller's own server shows the same counters, with zero remote responses
dropped. These counts describe queue saturation, not log-file retention.

Queued configuration commands are handled before log requests or responses.
A socket write already in progress cannot be interrupted; log reads and
messages remain bounded.

| Message | Meaning |
|---|---|
| This server is offline. | The server's agent is not connected. Its log can be read when it reconnects. |
| This server is answering other access-log requests. | Two requests for this server are already running. **Retry** in a moment. |
| Update this server's agent to view access logs. | The server runs an agent from before access logs. |
| This server did not answer in time. | The server took longer than 10 seconds, or could not read its log. **Retry**. |

## Size, age and masking

On **Servers**, open a server's configuration page and choose **Access log
settings**:

- **Size limit (MB):** 10 to 10240 MB, 100 by default.
- **Age limit (days):** 1 to 90 days, 7 by default.
- **Mask client addresses:** off by default.

The limits apply to the server's access log as a whole, across all its hosts:
when either is reached the oldest data is removed first. Rows older than the
age limit are never shown. A change reaches the server through its normal
configuration update, without a restart.

Full client addresses are kept by default, for incident investigation. With
**Mask client addresses** on, the server writes only the network part of each
address (the first three parts of an IPv4 address, the first 48 bits of an
IPv6 address), so it never stores the full address. Rows written before
masking was turned on keep full addresses until they age out. Both the Access
Logs page and, with that server chosen, the
[Security Events]({{< relref "/security-events" >}}) page say whether masking
is on. Security events always keep full addresses.

## Where the log is written

Each server's Caddy writes `access.log` beside the WAF log:
`/var/log/posternproxy-waf/access.log` on a remote server, and on the
controller when it can write there; otherwise `access.log` in the
controller's data directory. Rolled files are kept uncompressed beside it. Access records are kept
out of Caddy's default log, so they do not reach the system journal. Set
`POSTERNPROXY_ACCESS_LOG` to use another file. If Caddy cannot write there, the
server keeps serving without the log and management pages say **applied, but some
logs are off**. See
[Log folder on older Linux servers]({{< relref "/administration/upgrading" >}}#log-folder-on-older-linux-servers).

## API

All routes are admin only and read only:

- `GET /api/servers/{id}/access-logs`, with an optional `host` (one domain on
  that server);
- `GET /api/proxy-hosts/{id}/access-logs`,
  `GET /api/redirection-hosts/{id}/access-logs` and
  `GET /api/dead-hosts/{id}/access-logs`.

Each takes `before` or `after` (a cursor from a previous answer) and `limit`
(1 to 500). The answer is
`{"state": "...", "rows": [...], "older": "...", "newer": "...", "server_id": 1, "mask_client_ip": false}`,
and host routes add `logging_enabled`. `state` is `ok`, `offline`, `busy`,
`agent_too_old` or `unavailable`; only `ok` carries rows. Pass `older` as
`before` for the next older page, and `newer` as `after` for rows written
since. An invalid parameter returns 400.

`GET` and `PUT /api/servers/{id}/access-log-settings` read and change
`max_size_mb`, `max_age_days` and `mask_client_ip`; a value out of range
returns 400 naming the range.
