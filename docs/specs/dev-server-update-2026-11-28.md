# Development server update, 2026-11-28

- Status: delivered; authorized by owner in chat.
- Source: clean checkout at `9e6d993`; build identity
  `v0.1.5-beta-16-g9e6d993` (this execution note is not a product change).
- Target: the existing native Ubuntu amd64 development-server installation.
- Scope: run `go run ./scripts/check`, build embedded frontend, controller,
  bundled agent and the current pinned Caddy including NTLM; deploy through
  the native installer with a private stopped-service backup.
- Preserve database, credentials, configuration, Caddy storage, SSH and UFW.
  Do not publish a release or enable NTLM on existing hosts.
- Applicable decisions: ADRs 0002, 0003, 0004, 0006 and 0013.
- Acceptance: required check command passes; bundle checksums verify; native
  installation succeeds; services enabled/active; installed versions and Caddy
  modules match; schema migrates with existing records preserved; UI/API and
  configured local traffic remain operational; public management remains blocked.
- Recovery: on failure restore matching pre-update database/data, configuration,
  service units and binaries with services stopped, then restart and verify.
- Known pre-update state: v0.1.5-beta controller/Caddy active, standalone agent
  inactive, UFW active, Tailscale still NeedsLogin.

## Evidence

- `go run ./scripts/check` passed in 1m3s, including both target static-analysis
  passes, tests, security scans and frontend pipeline; no reported vulnerabilities
  or leaked secrets. Log: `tmp/dev-server-check-2026-11-28.log`.
- `scripts/build.ps1 -GoOS linux -GoArch amd64` succeeded with explicit version
  `v0.1.5-beta-16-g9e6d993`. Log: `tmp/dev-server-build-2026-11-28.log`.
  Built the UI, controller, agent and current pinned Caddy including NTLM.
- Upload manifest verified on target. Ran native installer with `--assets-dir`
  and `--skip-packages` (existing prerequisites retained), without firewall flags.
- Private stopped-service recovery backup:
  `/root/posternproxy-dev-9e6d993-20261128/pre-update.tar.gz`.
  Includes the actual Caddy binary at `/usr/bin/caddy`, controller/agent, data,
  Caddy storage/configuration and service files. Private installer log and
  `result.json` are retained in the same directory.
- Installed controller and agent both report the intended version; installed
  binary hashes match the local manifest. Caddy reports the pinned NTLM module.
- Controller/Caddy enabled and active, tailscaled active, no failed systemd units.
  UI, both referenced frontend entry assets, version API and loopback Caddy admin
  API respond successfully.
- Database integrity check passed and `proxy_hosts.ntlm_enabled` exists. Existing
  user, host and certificate records retained their pre-update fields; counts:
  1 user, 1 parked host, 0 proxy/redirect/stream hosts, 0 certificates.
  Existing parked-domain HTTP response status is preserved. Password hashes,
  controller config, persisted secret where present, SSH authorized_keys and UFW
  user-rule hashes unchanged. UFW remains active with the same rules.
- Fresh SSH succeeds. External TCP probes: 80/443 reachable; 81/2019/8443 blocked.
  No standalone agent was enabled. Tailscale authorization remains pending.
- This is a development deployment, not a tagged release or IIS/NTLM acceptance.
  Authenticated browser workflows were not rerun; existing credentials were not
  reset. No end-to-end NTLM authentication claim is made.
- Build-generated changes to tracked `internal/ui/dist/index.html` were restored
  from HEAD after packaging; product source remains unchanged. This spec is the
  only workspace change from this task.

## Installed SHA-256

| Binary | SHA-256 |
| --- | --- |
| Controller | `ed76cdc7f185416ef4fcf46b6eda3aa8b5b5d4de6d48ab3afbfc0eba00222f67` |
| Agent | `18b7ed878ae840ef7bdb6cd98b78e25d50461ec9e0544fcae3abf0fbad3046d4` |
| Caddy | `c5726298e91962df9215e39a5ba7098c514824184274fb58e10062ac2f4b2938` |
