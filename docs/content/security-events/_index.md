---
title: Security Events
weight: 77
---

# Security Events

**Security → Security Events** lists security-relevant events from every
server: the controller's own server and each remote server look and behave the
same here. Only administrators can open the page or call its API.

## What is recorded

| Category | Outcome | Recorded when |
|---|---|---|
| Access list | Denied | An access list refuses a client. The reason names the list. |
| Rate limit | Denied | A host's rate limit rejects a request. |
| WAF | Logged or Denied | The WAF matches a rule. The match also stays on **WAF Matches**. |
| Sign-in | Failed | A sign-in to PosternProxy fails. |
| Agent connection | Connected or Disconnected | A remote server's agent connects or drops. |
| Certificate | Succeeded or Failed | A certificate order is attempted. |

A response that the upstream application itself returns with 403 is not an
access-list event. An access-list refusal still returns an empty 403 to the
client, even on a host with a custom 403 error page.

A failed sign-in records the client address that the sign-in log line (and
fail2ban) uses. It names the account only when the email matches an existing
account, and records "Unknown account" otherwise. The password is never stored.
A wrong MFA or recovery code, a password attempt on an account that signs in
with OIDC, and a rejected OIDC sign-in are also failed sign-ins. An OIDC
provider that cannot be reached is not.
Successful sign-ins stay in the [Audit Log]({{< relref "/audit-log" >}}).

An agent that reconnects repeatedly records its first connect or disconnect in
a minute at once, then one summary row (for example "×5") for the rest of that
minute.

Certificate events cover both kinds of issuance. For a server in `remote` TLS
validation mode, the controller records one event per order attempt, not per
check during the retry backoff. A server that obtains its own certificates
reports its Caddy's attempts through the agent. A failed attempt may appear
once per certificate issuer that Caddy tried.

Caddy certificate failures use a fixed reason rather than retaining raw
provider error text, and omit issuer details. The same restriction applies
to controller-issued events and agent-supplied events. Request-log files remove headers and queries and redact
path segments of 20 or more characters before writing, including long word
slugs. Older files are not rewritten during an upgrade.

Portable configuration exports do not include security-event history.

## Filters and paging

Filter by server, proxy host, category and outcome. The list shows the newest
events first; **Load more** fetches older ones. Changing a filter starts again
from the newest.

When the selected server is offline the page says so. Events it reported
earlier stay listed with their server and time; new ones arrive when its agent
reconnects.

## What is kept

Events are stored in the controller's database for 30 days or 50,000 rows,
whichever comes first. Access-list, rate-limit and WAF events are each capped
at 15,000 rows, so a flood of refused requests cannot push out sign-in, agent
connection and certificate events. Paths are stored without the query string, and path
segments that look like tokens or keys are replaced with `[redacted]`. Client
addresses are kept in full for incident investigation, even on a server that
masks its [access logs]({{< relref "/access-logs" >}}); with a server chosen,
the page says whether that server masks them.

## Where events come from

Each server's Caddy writes refusals and certificate attempts to a capped
`security.log` beside the WAF log (on a systemd install,
`/var/log/posternproxy-waf/security.log`; on Windows, `security.log` next to
the WAF `matches.log`). The file rolls at 5 MB and keeps one old copy. Remote
agents send new lines to the controller over their existing connection; the
controller reads its own server's file the same way and stores both through the
same checks. Set `POSTERNPROXY_SECURITY_LOG` to use another file.

If Caddy cannot write to that folder, the server keeps serving without the log
and management pages say **applied, but some logs are off**. Refusals are still
enforced but not recorded. See
[Log folder on older Linux servers]({{< relref "/administration/upgrading" >}}#log-folder-on-older-linux-servers).

The controller accepts an event only for the server whose agent sent it, and
drops an event that names another server's host.

## API

`GET /api/security-events` returns `{"events": [...], "next_cursor": "..."}`.
Query parameters: `server_id`, `proxy_host_id`, `category`, `outcome`, `since`
and `until` (RFC 3339), `cursor` (from `next_cursor`) and `limit` (default 50,
at most 100). An invalid parameter returns 400. There is no write route.
