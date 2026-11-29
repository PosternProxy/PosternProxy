# Auto HTTPS saves proxy hosts as HTTP

- **Reported:** 2026-11-28 by Michael, with a screenshot showing Auto and HTTP only on the same hosts.
- **Status:** Built, verified and deployed to the development server.
- **Scope:** proxy-host form defaults, SSL mode transitions and list labels.
- **Agreed by:** Michael: "write up a bug report and fix", following the confirmed diagnosis.
- **Architecture:** ADR 0001; Caddy continues to own TLS and certificate issuance.

## Reproduction and impact

1. Add a proxy host and leave the selected Auto HTTPS mode unchanged.
2. Enter a domain and upstream, then save.
3. The list shows Auto alongside HTTP only. No certificate is requested.

Before the fix, the form defaulted `ssl_forced` to false. Selecting Auto HTTPS
cleared `http_only` and `certificate_id` without enabling `ssl_forced`. Caddy's
translator correctly serves a host without a certificate or forced HTTPS only
on HTTP. The list and edit form incorrectly inferred automatic HTTPS from the
absence of an explicit HTTP-only flag and custom certificate.

Visitors therefore receive HTTP despite the selected Auto HTTPS option.
Changing the upstream scheme to HTTPS does not enable visitor TLS.

## Acceptance criteria

1. A new host defaults to Auto HTTPS and saves `ssl_forced=true`,
   `http_only=false`, and no custom certificate. Its upstream scheme is unchanged.
2. Selecting HTTP Only clears forced HTTPS, the certificate and HSTS. Switching
   back to Auto HTTPS enables forced HTTPS in both the basic form and SSL tab.
3. A legacy host without forced HTTPS or a certificate displays HTTP in the list
   and HTTP Only in the edit form. An unrelated edit preserves its stored
   transport flags; explicitly selecting Auto HTTPS enables it.
4. Custom-certificate and TLS-passthrough behavior is preserved. Existing hosts
   are not migrated or silently switched to HTTPS. Saved-but-unapplied errors
   remain visible and retries update the saved host.

## Verification and recovery

Playwright tests use the real controller API to verify persisted flags after
form submissions, including failed application. Existing Caddy tests verify
forced-HTTPS routing and HTTP-only behavior. These checks do not prove public
ACME issuance or a deployed installation's DNS and firewall configuration.

After deploying the fix, edit each affected host, explicitly select Auto HTTPS
and save; check configuration application and TLS status. Choose HTTP Only for
hosts that should remain unencrypted. No bulk data change is part of this fix.

## Delivered fix and evidence

The shared form now enables forced HTTPS for new hosts and explicit Auto HTTPS
selections, clears it for HTTP Only, and infers existing hosts' mode from all
three persisted SSL fields. The list uses the same persisted flags to label
legacy HTTP hosts accurately. Backend defaults and stored hosts are unchanged.
User documentation and the Unreleased changelog describe the corrected behavior.

- Five independently written browser regressions failed against the original
  code for the expected flag/label mismatches, then passed with the fix.
- `npm run test:e2e -- ssl-modes.spec.ts --project=chromium`: all seven tests
  passed, including custom-certificate/HSTS preservation and clearing, and
  passthrough preservation. Tests are in `frontend/e2e/ssl-modes.spec.ts`.
- Final `npm run test:e2e`: all 24 browser tests passed in 35.3 seconds,
  including the SSL regressions, recovery, agent readiness and HTTPS sessions.
- `go run ./scripts/check`: passed in 54 seconds; 252 Go tests passed, four
  environment-dependent skips, no scanner/advisory findings, frontend pipeline
  passed. After the final test additions, type-check and lint passed again.
- `hugo --gc --minify`: passed (existing shortcode deprecation warnings).
- Independent read-only source review found no actionable defects. Its noted
  certificate/HSTS and passthrough coverage gaps were covered by the additional
  browser tests.
- The first full browser run hit HTTP 429 from the shared test-client budget.
  The SSL suite now uses its own identity through the harness's trusted loopback
  proxy, following existing recovery tests; production rate limits are unchanged.

Existing Caddy regressions cover forced-HTTPS and certificate-backed routing in
`internal/caddy/config_test.go`, with passthrough configuration coverage in
`internal/caddy/passthrough_config_test.go`. No live ACME or deployment result is
claimed by the local tests. Dev deployment and preservation evidence is recorded
in [dev-server-autohttps-update-2026-11-28.md](dev-server-autohttps-update-2026-11-28.md).
