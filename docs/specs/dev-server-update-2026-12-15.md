# Development server update, December 15

- **Status:** Delivered and verified on December 15, 2026.
- **Source:** isolated archive of `2b85158`, tagged `v0.2.0-beta`.
- **Target:** existing native Linux amd64 development installation.
- **Context:** management MFA/OIDC spec and ADR 0019; distributed certificate
  management and ADR 0018. No licensing change.
- **Procedure:** full gate, browser acceptance, standard source-built Linux
  bundle, private stopped-service backup, native installer and preservation,
  migration, binary/UI, service and external-port verification.
- **Preserve:** current password/accounts, credentials, host/ACL policies,
  certificates, settings/trust, SSH authorization and firewall. Existing users
  remain local with MFA unenrolled; existing servers retain self validation.
- **Recovery:** restore the stopped-service data/config/binary backup on failure.

## Evidence

Preflight found healthy controller/Caddy services on a fresh-VM build with schema
through migration 011. The source tree was clean; a deployment branch was created
before recording this note. No public release assets were available for the tag,
so the source build path is used.

The full gate passed: 373 Go tests passed, five skipped, frontend checks passed
and npm audit reported zero vulnerabilities. Govulncheck found no reachable
vulnerabilities; it reported advisories in unused imported/module code. All 43
browser tests passed, including MFA/recovery, OIDC settings, remote TLS
validation and WAF logs. Only disposable listener ports were remapped.

The standard Linux bundle built with isolated Go tooling. Its exact Caddy binary
passed `TestPinnedCaddyWAF` and `TestPinnedCaddyClientIdentityAndStreaming` in
isolated processes on the development host: WAF blocking/detection, spoofed-header
handling, visitor and peer ACLs, rate keys, bounded uploads, SSE and WebSocket.

A pre-existing failed `apt-daily-upgrade.service` was observed before installation;
application services were healthy. That unrelated OS maintenance failure remains.

Native installation succeeded after a private stopped-service backup. The
running API and bundled agent report `v0.2.0-beta`. Installed binaries and nine
served frontend assets matched the build hashes. Database integrity is `ok`;
existing account/password, host and other stored policy fields, settings, trust,
credentials, SSH authorization and UFW rules were preserved. The existing host's
HTTP response was unchanged. Migration checks confirmed local sign-in remains
enabled without MFA enrollment and server TLS defaults remain self validation.

Controller and Caddy remain active and enabled. Public ports 80/443 are reachable;
management ports 81/2019/8443 remain blocked or closed externally. A final remote
repository check confirmed default-branch HEAD still matches `2b85158`.

Bundle SHA-256:

- Controller: `3193e112c5fc0e50dfb590defac1b369d4d468964c16f452dc8ba4f882a4f686`
- Agent: `cd6d1808736a464f2c3784fe1c25d5fe8ecf4632f05cffe8943354b198f9fe13`
- Caddy: `4d4642ce273154df9bff4ee256ceaa6c7d7004b47fdc92dd6f649a5dda6304ac`

Recovery backup and detailed verification results remain in the server's private
deployment directory. No password reset, MFA enrollment, OIDC activation, remote
agent redeployment, public release or repository commit was performed.
