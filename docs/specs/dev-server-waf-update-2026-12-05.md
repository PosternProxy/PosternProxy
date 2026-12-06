# Development server WAF update

- **Status:** Delivered and verified on December 5, 2026.
- **Source:** isolated archive of `a34720f`, version `v0.1.5-beta-34-ga34720f`.
- **Target:** existing native Linux amd64 development installation.
- **Context:** Coraza WAF MVP and ADR 0016; remote status/provisioning changes.
- **Procedure:** full gate, browser acceptance, standard Linux bundle build,
  private stopped-service backup, native install and preservation/health checks.
  Exercise the pinned WAF integration test in an isolated Caddy process.
- **Preserve:** accounts/password, credentials, existing host and ACL policies,
  trust settings, certificates, configuration, SSH authorization and firewall.
  Existing hosts retain WAF disabled through migration 009.
- **Recovery:** restore the stopped-service backup if verification fails.

## Evidence

Preflight confirmed the controller and Caddy healthy on the previous build.
`go run ./scripts/check` passed: 296 Go tests passed, five skipped, security
scans clean, frontend type-check/lint/build passed. The frontend audit reported
one low-severity minimatch advisory, below the configured moderate threshold.
All 28 browser tests passed, including WAF mode persistence and HTTPS sessions.
Only disposable test listener ports were remapped; no assertions or application
source were changed.

The first bundle attempt stopped because Go rejected the shared xcaddy executable
as an existing non-object file. The standard build passed with an isolated Go
tools directory, preserving the shared tool.

The exact Linux Caddy binary passed `TestPinnedCaddyWAF` on the development
host using temporary listeners and storage, independently of live services.
Both blocking and detection cases passed, including module verification,
benign requests and matched rule logging. The live host policies were not edited.

Native installation succeeded after a private stopped-service backup. Controller
and bundled agent report `v0.1.5-beta-34-ga34720f`. Controller and Caddy are
active and enabled; a fresh systemd check found no failed units. The installed
Caddy reports `http.handlers.waf v2.6.2` and the pinned NTLM transport.

Installed binary hashes and six served UI assets matched the source build.
Database integrity is `ok`; migration 009 added WAF fields with existing hosts
disabled and detection as the default mode. Existing accounts/password hashes,
server records, host records, ACL modes/manual rules/feed entries, trust metadata
and settings were preserved. Existing enabled-host HTTP responses were unchanged.
Configuration, SSH authorization and active UFW rules were preserved. Public
ports 80/443 remain reachable; management ports 81/2019/8443 remain blocked or
closed externally.

Bundle SHA-256:

- Controller: `093fd92069ddb2d099785ffc99cad8ddf487c517f201c4c3d3478bf210491155`
- Agent: `c40c0f8f553674fddeccdc3bf742fa231ba8314dcaceec9d7c8f9398afd525e4`
- Caddy: `4e4f0c9815750c089e63e17df9943485186f8746e13440a4ca9a8745d6e882cd`

The recovery backup and detailed verification result remain in the private
deployment directory on the development server. Remote agents were not redeployed.
No password reset, policy change, public release or repository commit was made.
