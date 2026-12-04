# Development server provider-preset update

- **Status:** Delivered; owner requested the latest development-server update.
- **Source:** isolated archive of `3cf771c`, including trusted-proxy provider
  presets, manual refresh and custom-source URL controls.
- **Build identity:** `v0.1.5-beta-26-g3cf771c`.
- **Target:** the existing native Ubuntu amd64 development installation.
- **Context:** `trusted-proxy-presets.md`; ADRs 0001, 0002, 0003, 0004, 0006
  and 0008. Licensing and the outbound-only agent model remain unchanged.
- **Procedure:** full project gate, browser acceptance, native bundle build,
  private stopped-service backup, native install and verification of binary/UI
  hashes, services, database integrity and unchanged saved/applied trust policy.
- **Preserve:** records, credentials, encryption key, certificates, existing
  trusted ranges/header/source metadata, SSH and firewall configuration.
- **Recovery:** restore matching binaries/data/configuration from the stopped
  backup if verification fails. No provider refresh or policy change is part of
  deployment, and no release is published.

## Evidence

Preflight confirmed controller and Caddy active on the previous Phase 1 build.

- Full gate passed in 57 seconds: 265 Go tests passed, four environment skips;
  analysis, security scans, frontend checks and dependency audit passed without
  findings. All 25 browser cases passed in 36.2 seconds. Hugo also passed.
- Standard Linux amd64 bundle built from the source archive. Build log retained
  locally at `tmp/dev-server-build-3cf771c.log`; main workspace source untouched.
- Uploaded bundle checksums verified. Native installation completed using local
  assets and `--skip-packages`, without firewall flags. Private stopped-service
  recovery backup, installer log and result JSON retained on the development host.
- Installed controller, bundled agent and Caddy hashes match the manifest.
  Controller/agent report the expected build; controller and Caddy are enabled
  and active, with no failed systemd units. Fresh SSH succeeded.
- Served entry JavaScript/CSS and Settings/Trusted Proxies assets match the built
  hashes. UI/version and loopback Caddy admin APIs respond successfully.
- Database integrity passed. All existing user/server/ACL/client, host and
  certificate records and existing settings were preserved. Saved trust ranges,
  client-IP headers, source URLs/source identifiers and snapshot dates are
  unchanged. Running Caddy uses the same trust policy.
- Existing enabled-host HTTP response retained. Credential/config/secret, SSH
  authorized-key and UFW rule hashes unchanged; UFW remains active. External web
  ports reachable, management/internal ports blocked or closed.
- No provider fetch or preset application occurred during deployment, and no
  public release was published.

## Installed SHA-256

| Binary | SHA-256 |
| --- | --- |
| Controller | `da29d51af156579a1248da31b9f50f50c205d7edcc13307a288563fba914f935` |
| Agent | `26e837870d324d760d03b2c3c1558f0b2308959a0b0f8fd827d6fedb424a201c` |
| Caddy | `c5726298e91962df9215e39a5ba7098c514824184274fb58e10062ac2f4b2938` |
