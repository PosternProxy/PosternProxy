# Development server browser-stabilization update

- **Status:** Delivered and verified on December 1, 2026.
- **Source:** isolated archive of `7e916e2`, including committed browser-suite
  stabilization, the patched cross-spawn lockfile and the access-list work.
- **Build identity:** `v0.1.5-beta-26-g7e916e2`.
- **Target:** the existing native Ubuntu amd64 development installation.
- **Context:** `access-list-ip-feeds.md`, `local-server-status.md`,
  `trusted-proxy-presets.md`; ADRs 0001, 0002, 0003, 0004, 0006, 0008 and
  proposed ADR 0015. No licensing change or public release is in scope.
- **Procedure:** full gate/browser acceptance on the source snapshot, native
  bundle build, private stopped-service backup, native installation and verified
  binary/UI hashes, integrity, applied policy and service health.
- **Preserve:** current admin password, accounts, credentials, hosts,
  certificates, ACL match modes/manual and feed entries, trust metadata,
  configuration, SSH and firewall rules. No policy edit or refresh is performed.
- **Recovery:** restore matching data/configuration/binaries from the backup if
  any installation or preservation check fails.

## Evidence

Preflight confirmed controller and Caddy active on the previous development build.
The full `go run ./scripts/check` gate passed: 274 tests passed, four skipped,
with security scans and frontend checks/audit clean.

Browser acceptance initially passed 26 of 27 tests on two runs. The HTTPS test
sent a manual refresh while reload's session restoration was still in progress;
the trace showed a successful restoration refresh followed 18 ms later by a
rejected overlapping refresh. In the disposable test copy, waiting for the
restored admin menu before the manual refresh produced 27 passing tests. No
application source or assertions were changed. Browser ports were remapped only
in the disposable copy to avoid other local test servers. The committed HTTPS
test still needs its page-readiness synchronization corrected before claiming
the unmodified browser suite is stable.

The standard Linux amd64 bundle built successfully with the pinned Caddy and
NTLM module. Native installation succeeded after a private stopped-service
backup. Controller and bundled agent report `v0.1.5-beta-26-g7e916e2`.
Controller and Caddy are active and enabled; a fresh check found no failed
systemd units. All three installed binaries and six served frontend assets
matched the build hashes.

Database integrity is `ok`. Existing account/password hash, server, ACL/client,
proxy and parked-host records were preserved exactly; feed rows remain empty.
Settings, saved and applied trusted-proxy policy, credentials, configuration,
SSH authorization and UFW rules were preserved. Existing enabled-host HTTP
behavior was unchanged. Public ports 80/443 remain reachable; management ports
81/2019/8443 remain blocked or closed from outside.

Bundle SHA-256:

- Controller: `ff2506965d5d23a3826f018eadc8aac81de60a837d1be0932a14369e408e3c6b`
- Agent: `978e00c994c9bd02e0b684456eb8afe956d7f19e63dbc2b29170222b1d276193`
- Caddy: `c5726298e91962df9215e39a5ba7098c514824184274fb58e10062ac2f4b2938`

Recovery backup and detailed verification results remain in the server's private
deployment staging directory. No password reset, policy refresh, public release
or repository commit was performed.
