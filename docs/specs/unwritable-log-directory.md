# Configuration still applies when a server cannot write its logs

- **Date:** 2026-12-15.
- **Status:** agreed by the owner for `feature/security-events-and-access-logs`,
  and merged with it. Built; evidence in
  [release readiness](security-events-release-readiness.md).
- **Risk zones:** agents, multi-server.

## Problem

Generated configuration writes `security.log`, `access.log` and the WAF
`matches.log` to `/var/log/posternproxy-waf`. Only the installer creates that
directory, starting with v0.2.0-beta. On a server without it, Caddy refuses the
whole configuration:

`loading config: loading new config: setting up custom log 'security': opening log writer using …`

Before this branch only WAF hosts needed the directory. Now any host with an
access list, a rate limit or a certificate Caddy obtains itself does, so an
upgraded server could stop accepting every change.

## Behaviour

Routing must not depend on logging. When Caddy refuses a configuration because
it cannot open one of PosternProxy's own log files, the same configuration is
loaded again without that log, and the server reports which logs are off. The
decision uses Caddy's answer, not a guess about its permissions, because the
agent and the controller run as other users.

## Acceptance criteria

1. If Caddy refuses a configuration because it cannot open the `security`,
   `access` or `waf` log, that log alone is removed and the configuration is
   loaded again, at most once per log. Every other part is unchanged.
2. A log still writable keeps being written.
3. The default log keeps its exclusions, so access and WAF records never reach
   the system journal when their own log is off.
4. Any other refusal, including one that only mentions a log, fails as it does
   today with a single attempt and the original error. So does a refusal naming
   a log PosternProxy does not own.
5. A configuration Caddy accepts is sent once and unmodified.
6. Edges and the controller's own server behave the same way.
7. The configuration state is `applied`, at the right revision, with a fixed
   sentence naming the logs that are off. Caddy's text and file paths are never
   stored. Names from an agent are accepted only from the three known logs.
8. Management pages show the sentence, with **Retry sync**, until a later
   synchronization succeeds with every log. The periodic one-minute
   synchronization restores logging without any action once the directory works.
9. An older agent that reports nothing is treated as having every log on.

## Contract

- `caddy.LoadWithoutUnwritableLogs(config []byte, load func([]byte) error) (off []string, err error)`
  holds the shared behaviour; `off` is sorted.
- `agent.CommandResultPayload.LogsOff` (`logs_off`, omitted when empty).
- `ConfigState.Error` may be set while `Status` is `applied`. Sentence, with
  names in the order security, access, WAF: `Configuration applied, but this
  server cannot write its security and access logs, so new entries are not
  recorded. Check that Caddy can write to the log folder, then retry sync.`
  One log reads `its security log`; three read `its security, access and WAF
  logs`.

## Decisions made while writing tests

- If the retry is refused for another reason, that latest refusal is reported: it
  is what still blocks the configuration.
- A server with newer saved changes shows `queued` without the sentence; it
  returns with the next application.
- The sentence is absent while a synchronization is in progress and while an edge
  is offline, as every other status message is.
- A failed result keeps the failure sentence, whatever it says about logs.
- Log names are matched exactly.
- The page heading is `Server N: applied, but some logs are off`.

## Outside this change

An agent older than this release on a server without the directory still rejects
the configuration; the upgrade guide already requires matching agents and now
also shows how to add the directory. Creating it is not enough on an older
install: its systemd units also have to allow writing there.
