# Development server update, November 30

- **Status:** Delivered; owner requested the current development-server update.
- **Source:** immutable archive of `b5d0173` (trusted-proxy Phase 1), including
  committed Settings, Auto HTTPS and synthetic-soak changes.
- **Build identity:** `v0.1.5-beta-23-gb5d0173`.
- **Target:** the existing native Ubuntu amd64 development installation.
- **Decisions:** ADRs 0001, 0002, 0003, 0004, 0006 and 0008; trusted-proxy
  feature context in `trusted-proxy-presets.md`.
- **Scope:** run the full gate and browser acceptance against an isolated source
  archive, build the embedded UI/controller/agent/pinned Caddy bundle, verify
  checksums, back up stopped services privately and use the native installer.
- **Preserve:** existing records, credentials, encryption key, certificates,
  Caddy state, SSH and firewall rules. Verify the additive trusted-proxy schema
  and environment-policy migration without broadening trust.
- **Recovery:** restore matching binaries, configuration, database/data and
  service files from the stopped-service backup if installation or verification
  fails. No release publication, credential reset or host conversion is in scope.

## Evidence

Preflight found controller and Caddy active with the earlier Auto HTTPS
development build. The previous interrupted build completed locally, but was
not deployed; this task supersedes that staged bundle with the current revision.

- Full gate passed against the isolated source in 57 seconds: 259 Go tests
  passed, four environment skips, both-platform analysis and security checks
  passed without findings, and frontend type-check/lint/build/audit passed.
- All 25 browser acceptance cases passed in 37.1 seconds, including the updated
  Settings view, server picker, Auto HTTPS, recovery and agent readiness. Hugo
  also passed with existing shortcode deprecation warnings.
- Standard Linux amd64 build completed from the archived revision, with the
  embedded frontend and matching controller/agent version. Build log retained
  locally in `tmp/dev-server-build-2026-11-30.log`.
- Upload checksums verified. Native installation used local assets and
  `--skip-packages`, with no firewall flags. A private stopped-service recovery
  backup, installer log and result JSON are retained in the deployment's private
  staging directory on the development host.
- Installed controller, bundled agent and Caddy hashes match the built manifest.
  Controller and agent report the intended version. Controller/Caddy are enabled
  and active; no systemd units are failed. Fresh SSH succeeds.
- Served JavaScript/CSS entry assets and the Settings/Trusted Proxies lazy-loaded
  assets match local hashes. UI, version and loopback Caddy admin APIs respond.
- Database integrity passed. Existing user, server, ACL/client, proxy/redirect/
  stream/parked-host and certificate records were preserved. Counts: one user,
  one server, one ACL/client, one proxy host, one parked host; other host types
  and certificates empty. Existing settings were preserved while the one-time
  trusted-proxy migration marker was added.
- New trusted-proxy columns and environment-policy migration verified. Saved
  ranges/headers retain the prior trust semantics, and the running Caddy HTTP
  servers use the same ranges and header policy.
- Existing enabled-host HTTP status was retained. Credentials/config/encryption
  secret, SSH authorized-key and UFW rule hashes are unchanged. UFW remains
  active; external TCP probes found web ports reachable and management/internal
  ports blocked or closed.
- Main workspace product source was not modified by building; only this execution
  note was added. No release was published and no host was converted to HTTPS.

## Installed SHA-256

| Binary | SHA-256 |
| --- | --- |
| Controller | `3587d600f369f88438446c874f41be64744fd22515e0d70b39da8e07762d0ff8` |
| Agent | `0304114129051fa9180bab8933eb5ae8bceadd7b37837769ccbae665895a0d6e` |
| Caddy | `c5726298e91962df9215e39a5ba7098c514824184274fb58e10062ac2f4b2938` |
