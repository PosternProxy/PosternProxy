# System error pages and disabled proxy host 503 responses

- **Size:** Small feature
- **Zone:** Proxy-host configuration and Caddy translation
- **Status:** Built locally; full gate blocked by an existing historical scanner finding
- **Requested by:** Michael: offer a default or host-specific 503 page when disabling a host.
- **Architecture:** ADRs 0001, 0003, 0004 and 0008 apply; existing Caddy configuration delivery and licensing remain unchanged.

## Acceptance criteria

1. Disabling an HTTP proxy host offers removal from routing (the existing default) or HTTP 503. The choice persists per host and can be configured in its error-page settings.
2. The 503 response uses the existing custom 503 HTML for that host, falling back to the system default and then the built-in page. No upstream, location, advanced configuration or authentication handler runs for the disabled host.
3. Existing HTTP/HTTPS and certificate settings determine where the response is served. Re-enabling restores normal proxying. TLS passthrough cannot select 503 because Caddy does not terminate its TLS.
4. The existing admin-only disable endpoint accepts an optional boolean `disabled_503`; an empty request preserves the saved choice. State and choice update atomically with audit logging and normal configuration reconciliation.
5. Migration, backup and history restoration preserve the option; older data defaults to removal. Invalid passthrough/503 combinations are rejected.
6. Tests cover routing, persistence, validation and management UI behavior. Run `go run ./scripts/check` and record the result.

## System-wide defaults (expanded request)

- Add an admin-only System Pages UI for default 502 and 503 HTML. Blank values retain the current built-in proxy and parked-domain pages.
- Resolution is host custom HTML, then system HTML for that status, then the existing built-in page. This includes disabled proxy hosts serving 503 and parked hosts using 502/503.
- Store defaults in existing settings, with a 128 KiB limit per page, audit logging, and revision invalidation for every server in the same database transaction. Deliver through normal local/remote configuration reconciliation; offline agents receive current defaults on reconnect. Report saved-but-unapplied failures truthfully.
- Test default precedence, resetting, remote configuration payloads, offline reconciliation and the admin UI.

## Scope and security

Disabled-response behavior is limited to proxy hosts. System page defaults also apply to parked domains with matching statuses. No new listener, endpoint, dependency or agent protocol is introduced. Existing authenticated administrator editing of custom HTML is reused. A 503 page is public and must contain no secrets. Management security headers and authorization remain unchanged.

## Delivered behavior and validation

- Added System Pages under System navigation, an optional disabled-host 503
  response, and parked-domain 502 selection. Host custom pages override system
  defaults, and blank system settings retain existing bundled pages.
- Page-setting writes invalidate every server revision transactionally. Tests
  verify offline queuing, actual reconnect WebSocket configuration payloads,
  preservation of saved settings after apply failure, and continuing remote
  queuing when local application fails. Existing outbound agent delivery and
  acknowledged application are reused.
- Custom page bodies are redacted in settings audit snapshots. Host audit
  snapshots record the disabled-response choice. Backup round trips preserve
  pages and choices; old backups retain the removal default. History restoration
  includes the new option.
- Disabled hosts serving 503 remain certificate issuance, delivery and TLS probe
  targets. TLS passthrough cannot select the response. No new dependencies or
  licensing changes were introduced.
- `go run ./scripts/check` ran. All Go checks through vulnerability scanning
  passed; the gate stopped at a pre-existing historical gitleaks finding in
  `internal/accesslog/read_fields_test.go`, line 150, commit
  `4c088deb229ac0867efb8aa7a3a290932a9b368b`. The unrelated scanner configuration
  and historical fixture were left unchanged.
- Final `go run ./scripts/check -go`: 379 tests passed, five environment-dependent
  skips; formatting, vet, staticcheck, complexity, size, architecture/security
  checks and vulnerability scanning passed; the same historical gitleaks finding
  remains the blocker.
- `go run ./scripts/check -frontend`: passed type-check, lint, build and dependency
  audit (zero reported dependency vulnerabilities).
- `npm run test:e2e -- system-pages.spec.ts hosts.spec.ts --project=chromium`:
  all six browser regressions passed against the real disposable controller.
- Configuration-level tests verify HTTP/HTTPS route placement, custom-page
  precedence and re-enabling. No live deployment, ACME issuance or actual remote
  Caddy load is claimed; the agent-delivery regression inspects its received
  configuration payload.
