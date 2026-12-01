# Local server Caddy version and uptime

- **Size:** Small bug fix, local status reporting only.
- **Status:** Built and verified locally; not deployed.
- **Agreed by:** Michael: "add that", following the diagnosis that local telemetry is missing.
- **Architecture:** ADRs 0001, 0004, 0006 and 0014. No protocol, licensing,
  authentication, deployment or data-plane changes.

## Acceptance criteria

1. Local server list/detail responses include controller runtime and the Caddy
   version from the configured local binary's Go build metadata. Missing or
   unreadable metadata leaves the version unknown without changing liveness.
2. The UI identifies uptime as controller runtime for local and agent runtime for
   remote servers. Caddy availability and remote heartbeat telemetry keep their
   existing behavior. Uptime is not machine or Caddy process uptime.

The local version describes the installed artifact configured by
`POSTERNPROXY_CADDY_BIN`; it cannot identify a separately hosted Caddy instance
or prove which binary an already running process loaded. No subprocess is run
and no new endpoint or database write is introduced.

## Verification

Regression tests cover local uptime, missing metadata, Caddy availability and
preservation of remote telemetry. Build-metadata tests cover version extraction.
`go run ./scripts/check` passed in 56 seconds: 260 Go tests passed, four
environment-dependent skips, security scans passed, and frontend type-check,
lint, build and dependency audit passed. The final installed-binary regression
also passed in a focused run after its addition. The regression failed against
the baseline with the expected missing uptime-clock field.

The initial sandboxed run could not download analysis tools or connect to
loopback test servers; verification succeeded with those permissions enabled.
Deployment is outside this change.
