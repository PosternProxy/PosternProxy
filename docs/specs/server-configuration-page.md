# Server configuration page

- **Status:** Built; merged on 2026-12-16 for v0.2.2-beta; full gate passes
- **Requested by:** Michael: replace the crowded server-row text actions with icons and/or a server configuration page.
- **Scope:** Frontend navigation and layout; existing server APIs, permissions, provisioning and outbound agent delivery remain unchanged.
- **Context:** Server version visibility and remote/local status parity specs; ADRs 0004, 0008 and 0018.

## Acceptance criteria

1. Server names and a labelled configure icon open an admin-only `/servers/:id` page. Rows retain a compact re-sync shortcut for online remote agents. Icons have accessible names, tooltips and keyboard focus states.
2. The page shows connection status, runtime versions, uptime, routes and server details, and groups HTTP/2 and TLS validation controls separately from remote connection and maintenance operations.
3. Existing edit, validation, provisioning, enrollment, synchronization and remove flows are reused. Local servers do not gain remote-only actions; manual agents cannot use SSH redeploy. Failed saves keep their existing error handling and never claim configuration application.
4. Direct navigation and reload work; unknown server IDs show a useful fallback. Removing a remote server returns to the list after success and preserves the confirmation/error dialog on failure.
5. Browser regressions cover navigation, reload, local/remote controls and TLS configuration. Update documentation and changelog; run the repository check and record the result.

## Constraints

No backend, authentication, licensing or agent-protocol changes. Keep existing work in this branch intact. Avoid copying operation implementations into a second view: the list and detail routes share their existing controller component and dialogs.

## Delivered and verified

- The server list now uses configure and remote re-sync icons with accessible
  names, hover labels and keyboard focus styles. Server names also open the
  dedicated page. The list scrolls horizontally on narrow screens.
- The detail page groups overview, HTTP protocol, TLS validation, connection,
  agent maintenance and removal controls. The list and detail routes reuse the
  existing handlers and dialogs. Local and manual-deployment restrictions remain
  intact. Route changes close dialogs and clear displayed enrollment material.
- A failed HTTP/2 application now refreshes the saved server state so the switch
  reflects persisted configuration while the apply error remains visible.
- `npm run test:e2e -- server-details.spec.ts tls-validation.spec.ts --project=chromium`:
  three browser regressions passed. They cover name/icon navigation, reload,
  missing servers, saved-but-unapplied HTTP/2 changes, remote editing, removal and
  cancellation, and persisted TLS validator selection. The rendered detail-page
  screenshot was visually inspected.
- `go run ./scripts/check`: Go checks, 379 passing tests with five environment-
  dependent skips, security analysis and vulnerability scanning passed. The full
  gate stopped at the existing historical gitleaks finding documented in
  [disabled-host-503.md](disabled-host-503.md). No scanner allowances were changed.
- `go run ./scripts/check -frontend`: type-check, lint, production build and
  dependency audit passed, with zero reported dependency vulnerabilities.
- Merged with v0.2.1-beta: **Access log settings** moved from the server row to
  its own section of the configuration page, for local and remote servers.
  After the merge `go run ./scripts/check` passed in full and all 76 browser tests passed.
- `git diff --check` passed. No deployment or real infrastructure change is part
  of this work.
