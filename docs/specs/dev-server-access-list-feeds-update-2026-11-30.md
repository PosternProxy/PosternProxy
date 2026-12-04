# Development server access-list feeds update

- **Status:** In progress; owner requested the latest development-server update.
- **Source:** isolated archive of `5e15e17`, including access-list peer matching,
  provider/URL feeds and configurable management API rate limits.
- **Build identity:** `v0.1.5-beta-29-g5e15e17`.
- **Target:** the existing native Ubuntu amd64 development installation.
- **Context:** `access-list-ip-feeds.md`, `trusted-proxy-presets.md`, ADRs 0001,
  0002, 0003, 0004, 0006, 0008 and proposed ADR 0015.
- **Procedure:** full gate and browser acceptance on an isolated source archive;
  build native bundle, privately back up stopped services, install and verify
  hashes, service health, UI assets, database integrity and record preservation.
- **Preserve:** existing accounts, credentials, hosts, certificates, trust
  ranges/header/source metadata, ACL rows, SSH and firewall. Existing ACLs must
  retain client matching after the additive migration; no feeds are applied.
- **Recovery:** restore the stopped-service backup on install/verification
  failure. No public release or existing policy change is in scope.

## Evidence

Preflight found controller and Caddy active on the previous provider-preset build.
Results will be recorded after execution.
