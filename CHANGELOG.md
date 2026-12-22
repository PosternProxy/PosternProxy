# Changelog

All notable changes to PosternProxy will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to use [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] 2026-12-22

First stable production release, exiting beta.

### Upgrade notes

- Upgrade the controller and remote agents together from the same `v1.0.0` release bundle.
- Back up your database before upgrading from `0.2.x-beta`; forward-only migrations (through 018) run automatically at startup.
- **Supported scope & documented limitations:**
  - **NTLM passthrough** remains **Legacy / IIS not verified** (concurrent connection-affinity isolation is verified against a synthetic stub; the real-IIS Extended Protection matrix is out of scope).
  - **OIDC SSO** is verified against synthetic/mocked OIDC flows; live Entra ID / Okta / Auth0 tenant testing was not exercised before tagging.
  - **Controller-managed UFW enforcement / egress lockdown** and **WAF client-IP logging** are tracked for post-`1.0.0` (`v1.1.0`).

### Added

- Server detail pages report host security status per node: CrowdSec presence/service state, UFW firewall state, SSH public exposure, and (for the local controller) management listener exposure.

### Fixed

- Nginx import preview and confirm no longer serialize empty `warnings`, `proxy_hosts`, `redirection_hosts`, or `errors` slices as JSON `null`, fixing a blank screen when previewing configs without warnings or redirections.
- Configuration history entries now show which fields changed from the prior snapshot, a **View snapshot** preview, and a diff of what **Rollback** will change against the current configuration.
- Upstream health on the Dashboard now actively probes idle backends with a short TCP/Unix dial when Caddy's `/reverse_proxy/upstreams` reports `0` in-flight requests and `0` passive failures, so reachable backends show `healthy` and stopped/unreachable backends show `unhealthy` instead of staying `pending` on both the controller and remote agents.
- SSO links a first sign-in to the existing account with the same email when the provider marks the email as verified (`email_verified`, or `xms_edov` for Entra ID). An administrator no longer needs to link the identity by hand. A matching email that is not verified is still refused, now with reason `email_unverified`. For Entra ID, add the `xms_edov` optional claim.
- A failed SSO sign-in shows its reason on the login page. The login page dropped the result when it opened without a session, so a refused sign-in returned to the login form with no message.

## [0.2.2-beta] 2026-12-16

### Upgrade notes

- Two database migrations, 017 and 018, run when the controller starts. Back up
  first; an older controller must not be run against the upgraded database.
- The WAF now accepts `PUT`, `PATCH` and `DELETE` on every WAF-enabled host. The
  change applies when the upgraded controller next applies configuration.
- To use a private controller CA, upgrade the controller and its agents together.
  An older agent rejects enrollment JSON that contains a CA.
- If the management UI is itself a proxy host, keep its WAF on **Detection**. See
  [Protecting the management UI](https://docs.posternproxy.com/proxy-hosts/waf/#protecting-the-management-ui).

### Fixed

- The WAF in blocking mode no longer refuses every `PUT`, `PATCH` and `DELETE`
  request. The OWASP defaults allow only `GET`, `HEAD`, `POST` and `OPTIONS`,
  which broke edits and deletes in proxied applications, including PosternProxy's
  own management UI. All other rules still inspect these requests.
- SSO sign-in has its own rate limit of 20 requests a minute per IP, and opening
  the login page no longer counts as a sign-in attempt. SSO previously shared the
  limit of 5 a minute with passwords, so a second attempt could be refused with
  `rate limit exceeded`. Password and MFA attempts stay at 5 a minute.
- Single sign-on settings show the result of saving or testing beside the buttons.
  It previously appeared above the form, often out of view, so a refused save
  looked like nothing had happened.
- **Test saved connection** for single sign-on says why discovery failed: no saved
  issuer, an issuer mismatch with the exact value to use, DNS, a timeout, an
  untrusted certificate or an HTTP error. The controller log records the cause.
  The public sign-in page still shows only a generic message.
- Management pages show the status code when a request fails with an empty response
  over HTTP/2. The error was previously blank.
- Certificate upload shows why the server rejected a certificate or key instead of
  a generic "status code 400" message.

### Added

- Remote agents can connect to a controller whose certificate comes from a private
  CA. Set `POSTERNPROXY_CONTROLLER_CA_FILE` on the controller and every enrollment
  method delivers that CA to the agent, which trusts it only for the controller
  connection. The installer now explains an untrusted controller certificate
  instead of showing the raw TLS error.
- New **System Pages** let administrators define the default 502 and 503 HTML for
  proxy hosts and parked domains, with host overrides and automatic configuration
  updates to local and remote servers. Blank defaults keep the built-in pages.
- Disabled proxy hosts can optionally return HTTP 503 with the built-in page or the
  host's custom 503 page. The disable dialog and error-page settings keep the
  choice. TLS passthrough hosts are still removed from routing. A host that returns
  503 while disabled keeps its access log.

### Changed

- Server rows use configure and re-sync icons, and each server has its own
  configuration page for HTTP/2, TLS validation, access log settings, connection
  settings and agent maintenance.

## [0.2.1-beta] 2026-12-16

### Upgrade notes

- Upgrade the controller and its agents together. An older agent stays connected
  but cannot answer access-log requests.
- Linux servers installed before v0.2.0-beta may lack the log folder
  `/var/log/posternproxy-waf`. With a matching agent they keep applying
  configuration, without these logs, until the folder is added. An agent from an
  earlier release on such a server rejects the configuration instead. See
  [Log folder on older Linux servers](https://docs.posternproxy.com/administration/upgrading/#log-folder-on-older-linux-servers).
- Two database migrations, 015 and 016, run when the controller starts. Back up
  first; an older controller must not be run against the upgraded database.

### Fixed

- A server whose Caddy cannot open one of its log files, including the WAF log
  added in v0.2.0-beta, applies its configuration without that log instead of
  rejecting every change. Management pages name the logs that are off, and
  logging resumes by itself once the folder works.
- A host or certificate that was just created could appear twice in its list
  until the page was reloaded.

### Added

- New **Security Events** page under Security, for administrators. It lists
  access-list and rate-limit refusals, WAF matches, failed sign-ins, agent
  disconnects and reconnects, and certificate issuance attempts from every
  server, the controller's own included, with filters by server, category and
  outcome. Each server's Caddy now writes a capped `security.log` beside the
  WAF log; agents report it to the controller, and the controller reads its own
  copy the same way. Events are kept for 30 days or 50,000 rows, with
  access-list, rate-limit and WAF events capped at 15,000 each. Repeated agent
  reconnects within a minute are summarized into one event. Failed sign-ins,
  including wrong MFA codes and rejected OIDC sign-ins, name the account only
  when it exists, and never store the password. Paths are
  stored without the query string, and long or secret-looking path segments are
  redacted; each server's Caddy removes both, along with request headers, before
  it writes the security log. Certificate failures carry a fixed reason, never
  the provider's text. An agent can report only the kinds of event its own Caddy
  produces. An access-list refusal still returns an empty 403, including on
  hosts with a custom 403 error page. `GET /api/security-events` is admin only.
- New **Access Logs** page under Security, for administrators. Proxy,
  redirect and parked hosts can each keep an access log ("Keep an access log
  for this host", off by default); a host with logging off changes nothing in
  the generated configuration. Rows hold time, host, method, path without
  query string, status, duration, size and the trusted client address, and
  nothing else, except that a 403 sent by the upstream is marked as such. Path
  segments of 20 characters or more are redacted before a row is written.
  Logs stay on the server that handled the traffic: the controller's own server reads its file and a remote server answers over its
  agent connection, with paging back through rolled files and a live tail
  that checks every two seconds and stops after 10 minutes. An offline,
  busy or older agent is shown as such, never with stale rows. Each server
  has its own size limit (10 MB–10 GB, default 100 MB), age limit (1–90
  days, default 7) and an opt-in to mask client addresses as they are
  written; the masking state is shown on the Access Logs and Security Events
  pages, and security events keep full addresses. TLS-passthrough and stream
  hosts have no access log. The access-log routes are admin only and read
  only. The server of an agent from an earlier release shows
  "Update this server's agent to view access logs". Configuration always takes
  priority over log requests, and the page shows requests that were refused or
  dropped under load.

## [0.2.0-beta] 2026-12-14

- Added management TOTP MFA with single-use recovery codes, account enrollment,
  audited admin reset and `posternproxy reset-mfa --email` recovery.
- Added OIDC sign-in with an administrator-configured provider, explicit role
  mappings, identity linking, and retained local recovery login. Includes Entra
  ID, Okta and Auth0 setup guides; all features ship in the AGPL edition.
  An OIDC sign-in that would demote the last active administrator is refused.
- The synthetic soak no longer runs its own test worker out of memory on
  multi-hour runs, and it saves its summary every 20 cycles so an interrupted
  run keeps its resource samples. An 8-hour Linux soak now passes every
  resource budget.

- Release Docker images now contain the same checksummed controller, agent and
  Caddy binaries as the matching Linux release bundle, instead of a separate
  build from source. The Caddy build and the Docker images use Go 1.26.12, the
  same toolchain as the native binaries; Docker images previously compiled the
  controller and agent with Go 1.26.11. `docker/Dockerfile` and
  `docker/Dockerfile.agent` still build from source for local use.

- The Servers dashboard now shows each server's agent version and, for the local
  controller row, the controller version, alongside the Caddy version. Remote
  agents report their own build version on the heartbeat, and the remote Caddy
  version — previously always blank because it relied on an admin-API response
  header Caddy does not set — is now read from the installed Caddy binary via a
  path the systemd installer records. Docker deployments, which have no local
  binary path, show a blank Caddy version rather than a wrong one. Existing
  remote servers pick up both once their agent is reinstalled.

- Security includes a WAF Matches page for administrators. It lists recent
  Coraza rule matches from the local server and from remote agents, with
  filters for server and proxy host. Each row shows the time, server, proxy
  host, rule ID, whether the request was logged or denied, and the request
  host and path. Query strings, headers, and matched snippets stay on the
  server that handled the request. The page is empty for a server that has
  not reported. The audit log is unchanged, and the WAF remains off until an
  administrator enables it on a host.

- Proxy hosts can enable an optional Coraza WAF on the Security tab. It is off
  by default. Detection logs matched OWASP CRS rule IDs in the Caddy log and
  does not block; blocking denies requests the pinned ruleset marks. The
  ruleset ships with the controller and is written on each server when
  configuration is applied. TLS passthrough cannot be combined with the WAF.
  There is no in-product ruleset update, paranoia control, or per-host
  exclusion list. See the proxy-host WAF page.

- Add a distributed certificate manager that decouples ACME HTTP-01 validation
  from TLS serving for split-horizon-DNS and internal multi-server topologies.
  Each server now has a `tls_validation_mode` (`self` by default, or `remote`
  with a selected validator server) and optional `tls_cert_grouping`
  (`per_domain` default for isolated blast radius, or opt-in `per_host` shared
  multi-SAN certificates with zero-downtime SAN drift handling) configurable on
  the Servers page (admin-only, audited with before/after state, rejecting
  self-references and validator chains). In `remote` mode, the controller orchestrates RFC 8555
  HTTP-01 issuance (`POSTERNPROXY_ACME_DIRECTORY`),
  instructs the selected validator node to serve a scoped transient
  `/.well-known/acme-challenge/<token>` route on `:80` only for the duration of
  the order, and finalizes using a CSR generated on the serving node so private
  keys never leave the serving node or reach the validator. Signed certificate
  chains are delivered per server over the existing outbound agent channel and
  staged through `certstore` while local auto-HTTPS is disabled on `remote`
  servers. Renewal runs ahead of expiry and degrades gracefully if the validator
  is offline (existing certificates keep serving while a `renewal_pending`
  warning surfaces on the Certificates page). Operational resilience includes
  structured `missing_managed_key` reporting so serving nodes self-heal via
  automatic fresh-CSR re-issuance after a wiped volume or reprovision, a
  per-certificate **Reissue** action (`POST /api/certificates/managed/{id}/reissue`),
  grace-windowed garbage collection of superseded node-local keys and stored
  chains, full-sync fallback when a freshly enrolled validator has not yet
  applied its initial config, an ACME environment badge (staging vs
  production) on the Managed Certificates view, and CA rate-limit hardening
  (exponential retry backoff with `Retry-After` and account-wide 429 pause,
  deactivation of leftover authorizations on failed multi-SAN orders, pending
  CSR/key reuse across retries, and RFC 9773 ARI `renewalInfo` polling +
  `replaces` renewal orders). Servers left in `self` mode produce byte-identical
  generated config and trigger zero controller ACME activity. Switching a live
  server to `remote` keeps each existing site on its current Caddy-managed
  certificate until its managed certificate is issued, and changing the
  certificate grouping keeps the old certificates serving until then too.

- Remote servers now report TLS and upstream status back to the controller, so
  the certificate badge and upstream-health indicator on the Proxy, Redirection
  and Parked (404) host pages show the same status whether a host runs on the
  local server or a remote agent. Each agent runs the same checks the controller
  runs locally and reports them on its heartbeat; a server whose agent has not
  reported recently shows an "unknown" status rather than a stale healthy one.
  The old "Check TLS on node — inspect Caddy on this host's assigned node"
  fallback is gone. (Status reports carry only status, expiry and counters — no
  certificate or key material — and are attributed to the reporting agent's
  authenticated server.)

- The remote-server provisioning wizard no longer freezes on an early step when
  its progress stream stalls or drops. A briefly stalled SSE subscriber is kept
  (its skipped lines are replayed on reconnect) instead of being closed mid-run,
  so a finished install can no longer look stuck, and the stream reports a false
  failure no more. The wizard now reconnects automatically to the provision-log
  endpoint after a dropped stream, shows a "reconnecting…" state, and settles on
  the server's actual status so a stalled stream cannot present a completed or
  failed install as perpetually in progress.

- Provisioning log output is no longer littered with raw ANSI escape codes
  (e.g. `[90m…[0m`) from the remote agent installer's colorized output; the
  controller strips them before storing and streaming the log.

- The remote connectivity preflight now reports an actionable error when the
  agent cannot reach the controller — naming the host and port it tried and the
  likely cause (DNS failure, connection refused, or a firewall/timeout) — and a
  clearer message when the controller rejects the server identity or does not
  answer the verify endpoint, instead of surfacing a raw dial error or a late
  "waiting for applied configuration" timeout.

- Fix the Servers page **Redeploy** action, which attached to the read-only
  provisioning log stream without starting a run and so did nothing. It now
  POSTs to `/api/servers/{id}/provision` to trigger a fresh run (falling back to
  watching an in-progress run on `409`). The **Edit** dialog now exposes the
  hostname/IP and the password/private-key authentication toggle, and persists
  the hostname, so every provisioning field can be changed after creation.

- Refresh the Access List screenshot for match modes and feeds, and add UI
  screenshots to the Trusted Proxies, proxy-host, parked-domain, setup and administration guides.

- Document the Security → Trusted Proxies workflow, provider previews and
  environment migration; expand Access Lists documentation for client/peer
  matching, provider and URL feeds, manual refresh and CDN origin restrictions.

- Match the documentation site to the Admin UI's slate and indigo palette,
  use the dark logo and a dark documentation shell with top-bar search and a
  readable article width, and add screenshots from a local example instance.

- Authenticated management API routes stay limited to 120 requests per minute
  per IP by default. `POSTERNPROXY_API_RATE_LIMIT` overrides that limit. The
  browser suite raises it so a full run is not cut off mid-scenario.

- Access lists can match the connection peer (`remote_ip`) instead of the
  trusted visitor IP, so an origin can allow only a CDN or WAF edge and deny
  direct connections. Lists can also take rules from a built-in provider preset
  or an admin-supplied https URL: refresh previews the ranges and an as-of date
  and writes them only when saved, replacing that feed alone. Oversized feeds
  and non-public URLs are refused. Existing lists stay on client identity, so
  their generated config is unchanged.

- Add a per-server Trusted Proxies page under Security. Trusted-proxy ranges move
  from the `POSTERNPROXY_CADDY_TRUSTED_PROXIES` env blob (migrated once on upgrade)
  into per-server database state with a selectable client-IP header, so each
  server's access-list matching, rate limiting and logging use the right client IP.
  Built-in presets for Cloudflare, AWS CloudFront, Google Cloud and Fastly offer a
  dated snapshot and an admin-triggered "refresh from source"; a custom source URL
  is supported under SSRF controls (https only, private/internal addresses refused).
  All changes are admin-only, audited, and apply after re-sync; `0.0.0.0/0` is
  always rejected.

- Show the local server's installed Caddy version and controller uptime on the
  Servers page. Uptime labels distinguish controller runtime from remote agent
  runtime; neither represents machine or Caddy process uptime.

- Expand the Settings page into a read-only view of the controller's effective
  non-secret configuration: every environment variable in use with its value,
  whether it is overridden or default, plus the data directory and build version.
  Secrets and first-boot-only bootstrap values are never exposed. Backed by a new
  admin-only `GET /api/system/environment`. The installation docs now explain how
  and where to set variables (systemd, Docker, Windows, manual).

- Surface remote-provisioning readiness in the Add Server flow. When the
  controller has no valid `POSTERNPROXY_CONTROLLER_URL`, the wizard now explains
  that remote provisioning is unconfigured and how to set it, and blocks submit,
  instead of failing late with an opaque `400`. A new admin-only
  `GET /api/servers/capabilities` reports this, and the Settings page shows the
  controller URL read-only alongside the other environment-sourced values.
  Single-server deployments are unaffected.

- Add an opt-in synthetic control-plane soak for repeated browser host
  configuration, agent acknowledgement, rejection/retry and reconnect cycles,
  with controller/browser resource samples and a machine-readable report.
- Fix proxy-host Auto HTTPS saving as HTTP: new hosts now enable automatic TLS
  and HTTP redirects, and switching SSL modes updates the required flags.
  Existing HTTP hosts remain HTTP until Auto HTTPS is explicitly selected;
  their list and edit labels now reflect their saved configuration.

- Fix the server picker's backdrop blocking clicks on remote-server choices.

- Enforce the controller's package layering with an architecture test that fails
  the build on a forbidden import between `internal/` layers (ADR 0014), and
  require every HTTP route to declare its auth class so an undeclared entry point
  fails the build and the declaration is checked against real behavior.

- Add a legacy, opt-in NTLM authentication passthrough setting on proxy hosts. It is off unless an administrator enables it, keeps a single upstream and a direct browser connection, and does not change TLS verification. IIS behavior is not verified. A Caddy build without the pinned transport fails sync and leaves the last applied configuration in place.

- Pin the Apache-2.0 `github.com/PosternProxy/ntlm-transport` fork in the standard Caddy build so `http.reverse_proxy.transport.http_ntlm` is present. The fork fixes the upstream lock leak, drops transports left behind by failed authenticated requests, and limits each downstream connection to one upstream socket. The pinned revision is `v0.0.0-20261127162849-66b6501bd51c`.

- Initialize the browser test CSRF cookie through an authenticated safe request
  instead of racing dashboard requests after login.

## [0.1.5-beta] 2026-11-26

- Release IIS-owned HTTP ports on disposable Windows CI runners and check required
  TCP/UDP ports before service qualification starts.

- Start traffic acceptance cases on fresh connections after Caddy policy reloads
  to avoid intermittent broken-pipe failures during the upload check.

- Report redacted agent, configuration and listener diagnostics when Windows
  service qualification times out instead of hiding polling errors.

- Keep text files, including PowerShell scripts, on LF across platforms to avoid
  Git line-ending conversion warnings on Windows.

- Invalidate agent transport credentials when their API token or owner authority
  is revoked, and close connected agents after credential changes.
- Export configuration tables and portable server mappings from one SQLite
  snapshot so concurrent edits cannot produce inconsistent recovery archives.
- Require the full CI suite before creating release drafts.

- Include shared branding assets at their expected relative paths during Docker
  frontend builds and allow an explicit Node heap limit on small build hosts.
- Quote the Compose JWT-secret validation expression so its explanatory text
  parses as valid YAML.
- Fix Windows installer read/execute ACL encoding, verified with elevated native
  filesystem permission tests.
- Preserve the bootstrap Caddy admin listener address when applying configuration,
  preventing Windows reload bind conflicts.
- Add native Windows controller/agent service installation with separate virtual
  accounts, protected DPAPI configuration, data-preserving reinstall/removal and
  supervised Caddy shutdown.
- Apply one reserved management-port rule to runtime startup and all native
  installer configuration paths.
- Retain native Linux amd64 releases alongside the added Linux arm64, Windows
  amd64 and Docker targets.
- Package Windows amd64 and Linux amd64/arm64 releases and add native service and
  multiarch Docker/Compose qualification before publication.
- Supervise both processes in Docker and persist Caddy storage in the data volume.
- Document the Docker, native Windows service, and Linux amd64/arm64 install paths:
  add a Docker getting-started guide and link the install methods from the
  installation and Getting Started pages.

- Expand browser acceptance coverage for encrypted backup/restore, real-agent
  applied readiness, and non-localhost HTTPS session/CSRF behavior.

- Apply explicit per-server Caddy trusted-proxy policies to visitor ACLs, rate
  limits and canonical upstream client headers, including location routes.
- Bound proxy request headers, header-read time, idle keepalive and upstream TLS
  handshakes while preserving uploads, SSE and WebSockets.
- Refuse to replace an empty or unreadable persisted controller encryption secret.
- Bound certificate multipart uploads and update frontend dependencies to clear
  the advisories identified during beta qualification.
- Keep SSH diagnostics separate from architecture, privilege and version probe
  output so noninteractive shell warnings do not break native agent provisioning.

### Fixed

- Enabling a TLS-passthrough host no longer rejects the whole Caddy
  configuration. The generated fallthrough used a nonexistent `layer4.handlers.http`
  module; non-passthrough HTTPS is now bridged to an internal loopback HTTPS
  listener over PROXY protocol, preserving the real client IP. Qualified with a
  live pinned-Caddy test that loads the full production config.
- The TLS-passthrough HTTPS bridge no longer advertises HTTP/3. The bridged
  HTTPS server offers only HTTP/1.1 and HTTP/2, so it cannot advertise the
  private loopback bridge port as an unreachable QUIC endpoint.
- Port 8443 is reserved for the TLS-passthrough bridge: the installer rejects it
  as a management port, preventing a bind collision that otherwise made Caddy
  reject the configuration when passthrough was enabled on the same host.
- UDP stream hosts now forward to their upstream over UDP. Previously the
  generated Layer4 proxy dialed the upstream over TCP regardless of protocol,
  silently breaking UDP forwarding; qualified with a live pinned-Caddy UDP test.
- Combined `tcp+udp` stream hosts now forward each transport to its own network.
  Previously both listeners shared a single TCP upstream dial, so UDP traffic in
  combined mode was sent over TCP.
- Rejected settings edits no longer record attempted values in the audit log.
  Unknown or secret-bearing keys (e.g. `api_key`) now have their values masked,
  so a rejected bulk update cannot leak a secret into the audit record.
- First-time controller installation prints the initial admin login after readiness,
  using temporary private runtime configuration instead of service password logs.
  Reinstalling preserves existing passwords.

- Native installers normalize the embedded Caddy verification script to Unix
  line endings, fixing Bash failures in Linux binaries built on Windows.
- Custom certificate uploads validate PEM, key pairing, server usage, domains
  and validity before storage, and save expiry metadata. Private source material
  is encrypted; per-server synchronization excludes unrelated certificates.
- Certificate activation stages immutable runtime pairs for Caddy's dedicated
  read-only group and retains the last applied material if replacement fails.
- Reviewed the documentation against the current UI, configuration, routes and
  services. Corrected agent packaging/provisioning guidance, log and password
  recovery commands, API CSRF examples, settings behavior, history retention,
  forwarding and certificate/audit claims; documented remaining beta limitations.
- Installation docs now show bundle extraction, the extracted `posternproxy`
  filename, and `--assets-dir .`, with a separate path for individual release binaries.
- Remote SSH installation uses verified prebuilt Linux artifacts and the native
  agent installer, passes credentials in private files, preserves firewall rules,
  and waits for authenticated acknowledgement of the current configuration.
- Settings display actual runtime values and reject ineffective changes. Audit
  access is admin-only, with additional redacted management events.
- Stream listener conflicts are rejected before saving. Dead hosts persist
  certificate and access-list selections; redirect/dead routes enforce IP lists.
- Release version stamping now survives process initialization; both binaries expose a version command.
- Caddy is updated to the patched 2.11.9 build and uses the pinned Go 1.26.11 toolchain across build paths.
- Controller containers now include the agent executable for SSH provisioning.
- New controller installations use a fail2ban filter matching the actual failed
  login request logs, with structured JSON logging enabled in the service.

### Added

- Admin sign-in and sidebar use the PosternProxy logo. Default proxy error and
  parked-domain pages include matching light/dark logos and automatically follow
  the visitor's system theme without external image requests or JavaScript.

- Parked domains support an explicit HTTP-only mode without HTTPS routes or
  certificate distribution. Existing parked domains keep their HTTPS setting.
- Proxy, redirect and parked host lists share expandable TLS checks, alias results,
  expiry/check times and guidance to Caddy's actual ACME issuance logs. Resource
  IDs cannot collide across host types, and remote checks are labeled unavailable.

- `posternproxy-agent install --config-file` shares native service setup with the
  controller installer. Manual server enrollment and credential rotation display
  credentials once and disconnect replaced identities.
- Passphrase-encrypted version 2 recovery archives include custom certificate
  bytes and credential-free server descriptions, with explicit remote mapping or
  unenrolled creation. Restore separates database commit from configuration apply.
- Live custom TLS and cross-key clean recovery acceptance tests.
- `posternproxy install` installs the controller, release-matched Caddy and agent,
  hardened systemd services, fail2ban, and security updates. Assets are verified
  before system changes; local assets support source builds and offline delivery.
- Tagged-release packaging creates draft Linux amd64/arm64 releases with SHA-256
  manifests. Source build scripts also write manifests for local installation.

### Changed

- Go builds require Go 1.26+, with a patched toolchain preference; SSH cryptography dependencies and the WebSocket masking implementation are updated to fix reachable vulnerability findings.
- Controller installation no longer requires transferring shell scripts or a
  Caddy build helper. The shell entry point delegates to the Go subcommand.
  Existing configuration is preserved; UFW setup is opt-in, requires the actual
  SSH port, and preserves existing rules. SSH configuration is left intact.

## [0.1.3-beta] 2026-11-15

This release remains in beta. Upgrade the controller and agents together.
In-place upgrades from published earlier beta databases are still unqualified.
See the [beta upgrade and recovery guide](https://docs.posternproxy.com/administration/upgrading/).

### Added

- Release qualification foundations: frozen schema baseline tests, a disposable
  browser smoke harness, and live Caddy acceptance/CI checks.
- Persistent desired/applied configuration revisions, correlated agent results,
  automatic reconciliation on reconnect/restart, and a configuration status
  notice with admin retry. Restore reports application state separately from
  saved data. Live acceptance covers two outbound agents and controller restart.

### Fixed

- Access lists no longer block configuration generation on SQLite's single
  connection, and list changes trigger configuration synchronization.
- Host create/edit/disable/delete now report rejected configuration application
  while retaining saved desired state for retry; host moves synchronize both
  the old and new server. Host audit entries include safe before/after fields.
- Configuration history snapshots are encrypted at rest, including legacy
  snapshots protected during startup, and history listings omit their contents.
- Management token scopes come from validated credentials and cannot be elevated
  through headers or token minting. Account/password changes revoke existing
  credentials; sessions rotate refresh tokens and revoke on logout.
- Forwarding headers are accepted only from configured trusted proxy CIDRs.
  Agent authentication uses Authorization, and structured request logs omit
  credential-bearing URLs and headers. Controller and agents must be upgraded
  together; older query-token agents are rejected.

### Changed

- Traffic Forwarding now uses Caddy L4 stream hosts. The legacy iptables,
  socat, and `/api/port-forwards` paths were removed.
- Build scripts, Docker images, installers, and SSH provisioning share pinned
  Caddy, L4, rate-limit, and xcaddy versions. Installers reject incompatible
  existing Caddy builds, including builds missing required plugins.
- Documented the beta schema baseline and recovery limits; corrected unsupported
  Basic Auth, backup portability, and security rate-limit claims.
- Updated the docs site for scoped API tokens, session revocation, trusted
  proxies, coordinated agent upgrades, pinned Caddy provisioning, and rollback.

## [0.1.2-beta] 2026-06-20

### Added

- A firewall reminder in the Traffic Forwarding UI and docs: each forwarded port
  must be opened in the host firewall (ufw) and any upstream/cloud firewall, which
  PosternProxy does not manage.
- HTTP/2 is now a per-server setting (the Local controller and each remote managed
  server can differ), toggled on the Servers page. It replaces the old per-host
  HTTP/2 toggle, which never did anything (HTTP/2 is a property of the shared HTTPS
  listener, not a route). Turning it off restricts that server's HTTPS listener to
  HTTP/1.1.
- Live TLS certificate status for HTTPS-serving proxy hosts. A background probe
  completes a TLS handshake against the local Caddy listener (SNI per host) every
  60 seconds and reports whether Caddy is actually serving a valid certificate —
  shown on the Proxy Hosts list as TLS OK / pending / failed. This surfaces ACME
  provisioning that hasn't completed (e.g. DNS not yet pointed) instead of leaving
  HTTPS silently broken. Exposed at `GET /api/health/tls`.

### Fixed

- The audit log failed to load (HTTP 500 → "Failed to load audit log" in the UI):
  the `details` column was scanned directly into a `json.RawMessage`, which the
  SQLite driver returns as a string and cannot scan into that type. It now scans
  into a string first (matching every other JSON column), with a regression test.
- Critical: the branded host-down error pages used an `error` matcher
  (`http.matchers.error`) that does not exist in Caddy, so Caddy rejected the
  entire `/load` with HTTP 400. Because default 502/503 pages are generated for
  every host, this made **all** config syncs fail — Caddy stayed frozen on a stale,
  host-less config and every request fell through to the HTTP→HTTPS catch-all (so
  even HTTP-only hosts appeared to "always redirect to HTTPS"). Error routes now
  match the status code with Caddy's standard `expression` matcher
  (`{http.error.status_code} == NNN`).
- Proxy hosts now get polished, branded default host-down pages for upstream
  502/503 failures, including helpful operator checks and the running
  PosternProxy version. Custom 502/503 pages apply on plain HTTP routes as well
  as HTTPS routes.
- Dead (parked) hosts now serve a branded PosternProxy page when no custom body
  is supplied, with copy tailored to the status code (200/404/410/503, plus a
  generic fallback). Previously they returned a bare unstyled page, and a 200
  parked domain returned an empty body. A custom body still overrides the default.
- The Proxy Hosts status toggle now says Enabled/Disabled instead of
  Online/Offline, since it reflects whether the route is active, not whether the
  upstream is reachable.
- Backup **export and restore** were completely broken: both referenced an
  `access_list_auth` table that no longer exists in the schema, so every export
  failed with "no such table" and restore failed on its clear step. Removed the
  dead table from the backup table list, column allowlist, and restore clear
  order, and added a round-trip regression test.
- Redirection hosts now honor **Force HTTPS** and serve over plain HTTP. Like
  proxy hosts, they were force-redirected to HTTPS and mounted only on the :443
  server, so a redirect on an internal/un-pointed domain was dead. They now serve
  the redirect directly on :80 when Force HTTPS is off, and on :443 when forced or
  a certificate is assigned.
- Dead (404) hosts are now served over plain HTTP as well as HTTPS, so a parked
  domain responds without requiring a certificate.
- The proxy host **Advanced Configuration** field is now actually applied. The
  JSON object is shallow-merged into the host's generated Caddy route (overriding
  generated fields); previously it was stored and silently ignored. It is
  validated as a JSON object on save, and invalid JSON can never break the config
  push.
- Proxy hosts are now reachable out of the box. Previously every host was
  force-redirected from HTTP to HTTPS regardless of its **Force HTTPS** setting,
  and HTTPS only worked with a publicly-provisioned Let's Encrypt certificate — so
  hosts on internal domains, IPs, or domains without DNS yet were completely dead.
  The per-host `ssl_forced` setting was silently ignored when generating Caddy
  config; it is now honored:
  - **Force HTTPS off (default):** the host is served over plain HTTP on port 80
    immediately, with no certificate required and no ACME attempt.
  - **Force HTTPS on, or a certificate assigned:** the host is served over HTTPS
    (Let's Encrypt when forced without a cert), with HTTP redirected to HTTPS.
  - A host with a certificate but Force HTTPS off is served over both HTTP and HTTPS.
- Caddy's automatic HTTP→HTTPS redirects are now disabled so they cannot shadow
  the direct HTTP routes for hosts that opted out of Force HTTPS.
- Dashboard upstream health no longer reports idle or never-contacted upstreams as
  "Healthy". Caddy's `fails == 0` only means "no failures observed", which is also
  true of a dead backend that has had no traffic; upstreams are now shown as
  Healthy, Unhealthy, or No data (unknown) accordingly.
- The local server's status is now derived from a live Caddy admin-API probe
  instead of a seeded `online` value that was never reconciled, so the UI no
  longer shows green when Caddy is down or unconfigured.
- Adding or enabling a host when Caddy was started without a base config (e.g. the
  boot-time sync lost the race with Caddy) now self-heals: a failed incremental
  apply falls back to a full config resync instead of being silently dropped.
- The initial Caddy sync retries with backoff until Caddy's admin API is ready,
  rather than running once and leaving Caddy unconfigured if it wasn't up yet.

### Changed

- The **Docker** deployment option is hidden in the Add Remote Server wizard;
  remote servers are provisioned via systemd only. Docker agent provisioning
  isn't ready yet and would fail. The `deployment_type` field still defaults to
  `systemd`, and the backend keeps the `docker` code path for when it's ready.
- The management UI favicon now uses the PosternProxy mark instead of the
  default Vue icon.
- Caddy sync failures in the host services are now logged as structured warnings
  instead of `fmt.Printf` to stdout.

### Removed

- The **iptables** and **socat** port-forwarding methods, end-to-end (controller,
  agent, `internal/portforward`, the `port_forwards` table, API routes, and docs).
  Traffic Forwarding is now Caddy Layer 4 only — it covers every real-world
  TCP/UDP forwarding case and removes the OS-level privilege/firewall complexity.
- The per-proxy-host **WebSocket Support** and **HTTP/2** toggles, which were
  no-ops. Removed end-to-end: UI controls, model fields, and the
  `proxy_hosts.http2_support` / `proxy_hosts.websocket_support` columns (folded
  into the initial schema migration — pre-beta, so no upgrade path is provided).
- Phantom **Block Exploits** and **Cache Assets** fields from the proxy-host docs;
  they were never implemented (no code, schema, or UI).
- Documentation for unbuilt features that the app does not actually provide:
  access-list HTTP Basic Auth (IP rules only), certificate Let's Encrypt DNS-01
  challenge, and per-certificate renew/download. These are noted as potential
  future work rather than current capabilities.

## [0.1.1-beta] 2026-06-11

### Added

- A reproducible Hugo documentation site with the pinned Hugo Book theme and CI build validation.
- A dark default theme for the documentation site.
- PosternProxy branding in the documentation sidebar.
- Dark syntax highlighting and higher-contrast code blocks in the documentation site.

### Fixed

- Updated the frontend lockfile to use `shell-quote` 1.8.4, resolving a critical development dependency advisory.
- PowerShell cross-builds for Windows now produce `.exe` controller and agent binaries.
- Empty proxy-host collections now render correctly instead of crashing the embedded frontend, and the dashboard Add Proxy Host button opens the create form directly.
- Failed session refreshes no longer trigger a recursive request loop that can leave protected views blank.

### Changed
- Rebased Git Repository squashing commit history and started from base point 0.1.1-beta

## [0.1.0-beta.1] — 2026-06-09

### Added

- AGPLv3 licensing and documentation for separately available commercial terms.
- A project security policy and private vulnerability reporting process.
- A foundational GitHub Actions workflow for Go and frontend validation.
- This changelog and the staged [Beta release readiness plan](plans/beta-release-readiness.md).
- Root Makefile with `build`, `test`, `lint`, `clean`, `version`, and dev targets.
- Version embedding via `-ldflags` in both controller and agent binaries (all build paths: scripts, Makefile, Docker).
- `runtime/debug` build info fallback when ldflags are not used (e.g. `go run`).
- Unauthenticated `GET /api/version` endpoint for operational visibility.
- Version logged at controller and agent startup.

### Changed

- README overhauled: accurate Go 1.25+ prerequisite, Makefile usage, versioning and CI sections, Beta status note.
- Build scripts now inject version into the agent binary (previously only the controller received it).
- Build script comments updated to reflect Go 1.25+ requirement.
- Dockerfiles accept a `VERSION` build arg for version injection.
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` header added to all responses via `SecureHeaders` middleware.
- Authenticated management API routes now rate-limited at 120 requests/min per IP (previously unprotected).
- All documentation aligned with actual implementation: rate limit values, HSTS header policy, Go version, Docker capabilities.
- Go module path changed from `github.com/reamagnewire/posternproxy` to `github.com/posternproxy/posternproxy`.
- Copyright holder updated to "Cyclone Software Solutions, LLC" across LICENSE, LICENSING.md.
- Docker agent compose file documents capability requirements for port forwarding.

### Added (Tests)

- JWT token generation, validation, expiry, and signing-method tests (`internal/auth/jwt_test.go`).
- Auth middleware tests: valid JWT, missing token, invalid token, fallback resolver, error paths (`internal/auth/middleware_test.go`).
- Password hashing and verification tests (`internal/auth/password_test.go`).
- RequireAdmin and RequireScope middleware tests covering admin, non-admin, no-claims, scope presence/absence.
- Agent protocol message serialization roundtrip tests (`internal/agent/protocol_test.go`).
- Agent hub tests: online/offline state, Send behavior, pending sync, channel-full handling (`internal/agent/hub_test.go`).
- Caddy client tests using httptest: Load, GetConfig, SetPath, PatchPath, DeletePath, AppendToArray, GetUpstreams, Ping (`internal/caddy/client_test.go`).

### Fixed

- Default admin password is now randomly generated on first boot (previously `changeme123` was hardcoded in Docker compose and install script).
- CLA copyright holder corrected to Cyclone Software Solutions, LLC.
- Commercial licensing docs updated with real contact email.
- Install script post-install message now correctly directs users to service logs for the generated password.

[Unreleased]: https://github.com/PosternProxy/PosternProxy/compare/v0.2.1-beta...master
[0.2.1-beta]: https://github.com/PosternProxy/PosternProxy/releases/tag/v0.2.1-beta
[0.2.0-beta]: https://github.com/PosternProxy/PosternProxy/releases/tag/v0.2.0-beta
[0.1.5-beta]: https://github.com/PosternProxy/PosternProxy/releases/tag/v0.1.5-beta
[0.1.3-beta]: https://github.com/PosternProxy/PosternProxy/releases/tag/v0.1.3-beta
[0.1.0-beta.1]: https://github.com/posternproxy/posternproxy/releases/tag/v0.1.0-beta.1
