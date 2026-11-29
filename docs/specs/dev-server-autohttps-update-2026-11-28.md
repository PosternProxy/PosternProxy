# Development server Auto HTTPS fix update

- **Status:** Delivered; authorized by Michael: "update the dev server".
- **Target:** the existing Ubuntu amd64 development server.
- **Source:** HEAD `9e6d993` plus the uncommitted Auto HTTPS fix documented in
  `proxy-host-auto-https-bug.md`; not a clean/tagged release.
- **Build identity:** `v0.1.5-beta-16-g9e6d993-autohttps-dev1`.
- **Decisions:** ADRs 0001, 0002, 0003, 0004 and 0006.
- **Scope:** build the embedded UI, controller, bundled agent and pinned Caddy;
  verify upload checksums; take a private stopped-service backup; update through
  the native installer; verify installed hashes, version, services, served UI
  assets, database integrity and preservation of configuration/host records.
- **Preserve:** credentials, secrets, database, certificate material, Caddy data,
  SSH and UFW. Existing HTTP hosts are not converted; the owner can explicitly
  select Auto HTTPS after deployment. No release is published.
- **Prerequisites:** full project check passed, seven SSL browser cases and all
  24 browser acceptance cases passed; Hugo build and independent review passed.
- **Recovery:** stop services and restore the matching pre-update binary,
  database/data, config and unit backup, then restart and verify.

## Evidence

SSH preflight confirmed Linux x86_64, controller and Caddy active, and current
controller identity `v0.1.5-beta-16-g9e6d993`.

- `scripts/build.ps1 -GoOS linux -GoArch amd64` passed with the specified dev
  identity. Build log: `tmp/dev-server-autohttps-build-2026-11-28.log`.
- Upload checksums verified. The native installer completed using the local
  assets and `--skip-packages`, without firewall flags.
- Private stopped-service recovery backup:
  `/root/posternproxy-dev-autohttps-20261128/pre-update.tar.gz`.
  The same private directory retains the installer log and `result.json`.
- Controller and bundled agent report the new identity. All three installed
  binary hashes match the upload manifest, and Caddy retains the pinned NTLM
  module. Controller/Caddy are enabled and active; no systemd units are failed.
- Loopback version/UI/Caddy APIs passed. Served JavaScript and CSS entry asset
  hashes match the rebuilt embedded UI:
  `/assets/index-4BJkSCNC.js` and `/assets/index-DHBydhgi.css`.
- Database integrity passed. All existing user, host and certificate rows match
  the stopped-service snapshot; counts: one user, one parked host, zero proxy,
  redirect or stream hosts and zero certificates. Existing parked-host HTTP
  response status is preserved. No host records were converted to HTTPS.
- Credential/config/secret, SSH authorized-key and UFW rule hashes are unchanged;
  UFW status remains active. Fresh SSH succeeded. External TCP checks found
  80/443 reachable and 81/2019/8443 blocked or closed.
- The temporary build changes to tracked embedded UI files were restored from
  the pre-build copies; the source fix remains uncommitted. This was a dev
  deployment, with no public release or live ACME issuance claim.

## Installed SHA-256

| Binary | SHA-256 |
| --- | --- |
| Controller | `44d02ae475810affe3de59aeafa25dee81d1bb434068db750ea1c763de2ec9b3` |
| Agent | `6947dce446036e082ec9042df920f820c109fd30a9cf2048abbeaf7a4c748e91` |
| Caddy | `c5726298e91962df9215e39a5ba7098c514824184274fb58e10062ac2f4b2938` |
