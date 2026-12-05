# Development server update, December 1

- **Status:** Delivered; owner requested the current development-server update.
- **Source:** immutable archive of `a3de78f` plus the compatible `cross-spawn`
  lockfile security update, including local server telemetry, trusted-proxy
  presets and access-list peer matching/IP feeds.
- **Build identity:** `v0.1.5-beta-25-ga3de78f-devfix1` (history was rebased; the hash
  identifies this build rather than comparing the development commit counter).
- **Target:** the existing native Ubuntu amd64 development installation.
- **Context:** `local-server-status.md`, `access-list-ip-feeds.md`,
  `trusted-proxy-presets.md`; ADRs 0001, 0002, 0003, 0004, 0006, 0008 and
  proposed ADR 0015. No licensing or agent-connection-model change.
- **Procedure:** full project gate and browser acceptance against the source
  snapshot, native bundle build, stopped-service private recovery backup,
  native installation and post-install integrity/health checks.
- **Preserve:** the recently reset admin password and existing credentials,
  accounts, hosts, certificates, trust ranges/header/source metadata, ACLs,
  configuration, SSH and firewall rules. Existing ACLs retain client matching;
  deployment does not apply a feed or change a policy.
- **Recovery:** restore matching data, configuration and binaries from the
  stopped-service backup if installation or verification fails.

## Evidence

Preflight confirmed controller and Caddy active on the earlier provider-preset
build.

The initial gate found a newly published critical Windows build-tool advisory:
[CVE-2026-137199](https://github.com/advisories/GHSA-ghv9-86vm-4v8m).
The isolated lockfile update changes only `cross-spawn` from 7.0.6 to the patched
7.1.2 within its existing dependency range. The same minimal lockfile change is
retained in the working branch with a changelog entry; the gate is rerun against
the patched snapshot before building or installing. No production API change is
part of this dependency fix.

## Verification and installation

- Patched-snapshot `go run ./scripts/check` passed in 52 seconds: 274 Go tests
  passed, four environment skips; both-platform analysis, security scans and
  frontend type-check/lint/build/audit passed, with zero reported vulnerabilities.
- Browser fixtures used separate disposable ports to avoid another local run.
  One initial CSRF assertion saw 403 where the saved-but-unapplied fixture expects
  502; a clean full rerun, without disabling or weakening any checks, passed all
  27 cases in 37.1 seconds. Retain this as a test-repeatability follow-up rather
  than treating the first result as a pass.
- The Linux pinned-Caddy identity/streaming integration fixture passed all eight
  subtests, including actual peer-IP versus trusted-visitor ACL behavior. It ran
  on isolated loopback ports and private temporary state, without modifying the
  development installation's Caddy configuration. Hugo also passed.
- Standard Linux amd64 build completed. Build log retained locally at
  `tmp/dev-server-build-a3de78f.log`; product source was built from the pinned
  archive plus the documented single-entry lockfile update.
- Uploaded checksums verified. Native installation completed from local assets
  with `--skip-packages` and no firewall flags. Private stopped-service backup,
  installer log and result JSON are retained in the host's private staging area.
- Installed controller/agent versions and all three binary hashes match the
  bundle. Controller/Caddy are enabled and active, with no failed systemd units;
  fresh SSH succeeds. Six served entry/lazy frontend assets match built hashes.
- Database integrity and existing account/host/ACL/client/certificate/settings
  preservation passed. The recently reset admin password hash is unchanged.
  Existing ACLs retain client matching, manual entries remain untagged, and no
  feeds were created. Saved and applied trusted-proxy policies/source metadata
  are unchanged. Existing enabled-host HTTP response is preserved.
- Credential/config/secret, SSH authorized-key and firewall rule hashes are
  unchanged. UFW remains active; public web ports are reachable while management
  and internal ports remain blocked or closed. No release was published.

## Installed SHA-256

| Binary | SHA-256 |
| --- | --- |
| Controller | `ea7a19daf619943e86f7efe63ac523e36791b96bcd4077a1d4bf757c2098f5c6` |
| Agent | `97b727029c7094c55b084e606c5eb8dc1a7f463927ccb2458d24cdcb6c3087f3` |
| Caddy | `c5726298e91962df9215e39a5ba7098c514824184274fb58e10062ac2f4b2938` |
