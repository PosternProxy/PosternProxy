# Access lists: provider presets, URL feeds, and origin lockdown

- **Status:** Built. ADR 0015 stays Proposed until the owner accepts it. The live
  Caddy peer-matcher check is behind the `integration` tag and was not run;
  `go run ./scripts/check` covers the generated matchers, and `npm run test:e2e`
  covers the editor.
- **Size/zone:** large. Security-sensitive, changes generated Caddy matchers, adds
  schema and an admin-triggered outbound fetch. Requires extra review.
- **Requested by:** the owner: "if I set up Cloudflare to be my WAF, I would only
  want to allow access by Cloudflare proxy to the site, and deny from all others."
- **Decisions:** candidate ADRs for (1) a connection-source match mode on access
  lists and (2) populating access-list rules from provider presets and
  admin-supplied URL feeds. No licensing changes.
- **Depends on:** the trusted-proxy presets work (`trusted-proxy-presets.md`,
  branch `feature/security-trusted-proxies`) landing first, so the provider
  registry and SSRF-guarded fetcher can be shared rather than duplicated.

## Motivation

A common hardening pattern for a CDN/WAF (Cloudflare, etc.): lock the origin so
only the CDN's edge ranges may connect, and deny everyone else, forcing all
traffic through the WAF so attackers cannot bypass it by hitting the origin
directly. Access lists already express allow/deny IP rules, but two things are
missing: the ranges must be hand-maintained (CDN ranges change), and — subtly —
the current matcher does not match the right IP for this case.

External CIDR feeds are also useful for access control beyond CDNs: threat/deny
blocklists and externally-maintained partner allowlists published as plain-text
CIDR URLs.

## The matcher problem (central design point)

Access-list rules today use Caddy's `client_ip` matcher, which **respects trusted
proxies**. So when a server also trusts the CDN as a proxy (to recover the real
client IP), `client_ip` resolves to the **end user**, not the CDN edge — an
access list allowing the CDN's ranges would then match nobody and lock everyone
out. Origin lockdown must match the **actual connection peer** (`remote_ip`),
independent of trusted-proxy resolution.

Therefore an access list gains a **match mode**:

- `client` (default, current behavior): match the resolved client IP
  (`client_ip`, honoring trusted proxies). For end-user identity rules.
- `peer` (new): match the socket peer (`remote_ip`), ignoring trusted proxies.
  For origin lockdown — "only the CDN edge may connect."

In a Cloudflare-fronted deployment the two features are complementary: a
`peer`-mode allow list of Cloudflare ranges locks the origin, while trusted
proxies (the other feature) still recovers the real client IP for logging and
rate limits. Combining `peer` and `client` rules on a single host is out of
scope here (a host references one access list); this spec delivers per-list mode.

## Scope and boundary

Add a match mode to access lists, and let an admin populate access-list rules —
with an allow or deny directive — from a built-in provider preset or a custom
list URL, with a shown `as_of` and an admin-triggered "refresh from source". The
CDN provider registry and the SSRF-guarded fetcher are reused from the
trusted-proxy work.

Out of scope: automatic/background refresh (opt-in, later), multiple access lists
per host, fetching any URL that resolves to a private or internal address, and
changes to basic-auth handling.

## Shared extraction

Move the provider registry (Cloudflare, AWS CloudFront, Google Cloud, Fastly),
the bounded provider fetch, the SSRF-guarded custom-URL fetch, CIDR validation
reuse, and the preview shape out of `internal/trustedproxy` into a neutral
`internal/iplist` package consumed by both trusted proxies and access lists. The
SSRF controls (https only; reject loopback, RFC1918, ULA, CGNAT, link-local
including cloud-metadata, multicast, unspecified; re-check the connected address
to defeat DNS rebinding; no redirect to a rejected address) move unchanged. This
is a refactor with no behavior change for trusted proxies.

## Data model

- Access list gains `match_mode` (`client` default, or `peer`).
- A feed is an external source attached to an access list: its id, kind
  (`provider` or `url`), reference (a provider id or the https URL), directive
  (`allow` or `deny`), and `as_of`. A feed's fetched ranges are stored as access
  list entries tagged with the feed id; refreshing a feed replaces that tagged
  set. Manual entries remain untagged and are never touched by a refresh.

At config-build time the effective rule set is the manual entries plus every
feed's ranges, each applied with its directive.

## Refresh from source

Reuses the trusted-proxy flow: admin picks a provider preset or enters a custom
URL and a directive, the controller fetches (built-in registry URL, or the
custom URL under SSRF controls) and validates the ranges, and returns a preview
with a new `as_of` and a diff against the feed's current ranges. Nothing is
persisted until the admin saves. A provider preset may apply its shipped offline
snapshot without a fetch. `0.0.0.0/0` and invalid CIDRs are always rejected.

## Caddy generation

- `peer` mode emits `remote_ip` matchers; `client` mode keeps the current
  `client_ip` matchers. Existing lists default to `client`, so generated config
  is unchanged for them.
- Feed ranges expand into the same allow/deny route construction as manual
  entries (deny rules first; any allow entry makes the list an allowlist that
  denies all others).

## Scale

Threat feeds can carry tens of thousands of CIDRs, which inflates the generated
Caddy config and the matchers. Bound a feed's range count, surface the count in
the UI, and reject a feed that exceeds the bound rather than silently shipping an
oversized config. Report, do not hide, the size.

## UI

- Access List editor gains a match-mode control (Client identity / Connection
  source) with a one-line explanation of when to use `peer` (origin lockdown
  behind a CDN/WAF).
- "Add from preset" (the CDN providers, applied as allow for lockdown) and "Add
  from URL" (allow or deny), each showing `as_of` and offering refresh. A common
  preset flow: match mode `peer`, add Cloudflare as allow → "only Cloudflare may
  reach this host."
- Manual entries and feeds are shown distinctly; a feed shows its source,
  directive, range count and `as_of`, with Refresh and Remove.

## Security considerations

- Admin-only, audited (actor, IP, before/after).
- Outbound fetch reuses the shared SSRF controls; never fetch a URL resolving to
  a private/internal address; https only; bounded timeout and size.
- Never auto-apply a fetched feed; preview-before-save. No background refresh.
- Keep rejecting `0.0.0.0/0` and invalid CIDRs on every path.
- A `peer`-mode allow list is a hard lockout if misconfigured; the UI must warn
  that saving an empty or wrong allow list can deny all traffic to the host, and
  the controller must never widen trust silently on a stale feed — the `as_of`
  date is shown.

## Acceptance criteria

1. An access list has a match mode; `peer` emits `remote_ip` matchers and matches
   the connection peer even when the server trusts proxies, while `client`
   preserves today's `client_ip` behavior. Existing lists default to `client`
   with unchanged generated config.
2. A `peer`-mode allow list populated with a CDN preset denies a direct
   connection from a non-CDN address and permits one from a CDN range, with
   trusted proxies configured.
3. A feed can be added from a provider preset (snapshot offline, or refresh) or a
   custom URL with a directive; refresh previews new ranges and `as_of` without
   persisting, and only writes on save. Refresh replaces only that feed's ranges,
   leaving manual entries intact.
4. Every path rejects invalid CIDRs and `0.0.0.0/0`; the custom URL is refused
   when non-https or resolving to a private/internal address; an oversized feed
   is refused with a clear error.
5. The shared `internal/iplist` package backs both features; trusted-proxy
   behavior and tests are unchanged by the extraction.
6. Changes are audited. `go run ./scripts/check` and the browser suite pass.

## Phasing

1. Extract `internal/iplist` from `internal/trustedproxy` (no behavior change);
   re-point trusted proxies at it.
2. Access-list match mode (`client`/`peer`) end to end: schema, generation
   (`remote_ip` vs `client_ip`), API, and UI toggle.
3. Feeds: provider presets and custom URL with directive, refresh, `as_of`, size
   bound, and the editor UI.

## Implementation guide

Written so an implementer unfamiliar with the codebase can build this end to end.
Read `AGENTS.md` first; it governs everything below.

### Ground rules (non-negotiable)

- Work on a branch off `master`; never commit to `master`. Prepare the branch and
  a draft PR description — a human opens every PR; agents do not.
- Keep this and any spec model-neutral: address "the implementer", name no AI
  model, and keep real infrastructure identifiers out (use `example.com`, RFC 5737
  ranges like `192.0.2.0/24`).
- Before claiming any phase done, run `go run ./scripts/check` (gofmt, vet,
  staticcheck, complexity/size limits, tests, gosec/govulncheck/gitleaks, and the
  frontend type-check/lint/build). Separately run `npm run test:e2e` from
  `frontend/` — the browser suite is not part of `scripts/check`.
- Every HTTP route must be declared with its auth class in
  `internal/api/route_auth_test.go`, or the build fails. Mutating admin routes use
  `auth.RequireAdmin` and are audited (actor, IP, before/after) via the audit
  service.
- Migrations: add a numbered `NNN_*.sql` file under
  `internal/database/migrations/` (next number after the highest present). They
  run in filename order inside a transaction (`internal/database/migrate.go`).
  SQLite — `ALTER TABLE ADD COLUMN` needs a default.
- AI-hygiene check: no ticket IDs or `fixes #n` in code comments, no pedagogical
  comments explaining standard library or HTTP basics; `scripts/check` fails on
  them. Update `CHANGELOG.md` (Unreleased) for user-facing changes.

### Reference implementation to mirror

The trusted-proxy feature (same author, just built) is the template; copy its
shape rather than inventing a new one. Study, once its branch has merged:

- `internal/trustedproxy/providers.go`, `custom.go` — provider registry and
  parsers, the bounded provider fetch, and the SSRF-guarded custom-URL fetch
  (`ValidateCustomURL`, `isPublicIP`, `ssrfControl`, `parsePlainCIDRList`). **This
  is exactly what Phase 1 extracts.**
- `internal/services/trusted_proxy.go` — service methods: validation (reuses
  `caddy.ValidateProxyRanges`, which rejects `0.0.0.0/0`), audit, refresh-into-a-
  preview, the one-time env seed, and `Set…` storing source + `as_of`.
- `internal/api/handlers/servers.go` (the `*TrustedProx*` handlers),
  `internal/api/router.go`, `internal/api/route_auth_test.go` — route wiring and
  auth declaration.
- `frontend/src/views/TrustedProxiesView.vue`, `frontend/src/api/servers.ts` (the
  trusted-proxy functions) — the preset-picker / apply-snapshot / refresh-preview
  UI pattern to reuse.
- `internal/caddy/config.go` (how per-server trust and the client-IP header are
  emitted), `internal/caddy/types.go` (`Matcher.ClientIP` and `Matcher.RemoteIP`
  both exist), `internal/caddy/routes.go` (`buildIPRestrictionRoutes`,
  `restrictRoute`, `clientHeaders`).

### Phase 1 — extract `internal/iplist` (no behavior change)

Create `internal/iplist/` and move, unchanged, from `internal/trustedproxy`: the
provider registry + parsers, `Fetch`, `FetchCustom`, `ValidateCustomURL`, the
SSRF helpers (`isPublicIP`, `ssrfControl`), `parsePlainCIDRList`, and the
size/timeout constants. Keep CIDR validation where it is (`caddy.ValidateProxyRanges`);
`iplist` returns raw ranges and callers validate, as trusted proxies does today.
Re-point `internal/services/trusted_proxy.go` at `internal/iplist` and delete the
emptied `internal/trustedproxy`. Done when `go test ./...` is green and the
trusted-proxy browser tests are unchanged.

### Phase 2 — access-list match mode

- `internal/models/access_list.go`: add `MatchMode string` (`client` default, or
  `peer`).
- Migration: `ALTER TABLE access_lists ADD COLUMN match_mode TEXT NOT NULL DEFAULT 'client'`.
- `internal/services/access_list.go`: read/write and validate `match_mode`
  (`client`|`peer`).
- `internal/caddy/routes.go`: in `buildIPRestrictionRoutes`/`restrictRoute`, use
  `Matcher{RemoteIP: …}` when the list is `peer`, `Matcher{ClientIP: …}` when
  `client` (both types already exist). Thread the mode from the `AccessList`
  through the access-list handling in `internal/caddy/config.go`. `client` default
  must produce byte-identical config to today.
- `internal/api/handlers/access_lists.go`: accept/return `match_mode` on
  create/update (mutations already admin; no new routes, so no route_auth change).
- `frontend/src/views/AccessListsView.vue`, `frontend/src/api/accessLists.ts`: a
  Client identity / Connection source toggle with a one-line "use Connection
  source to lock the origin to a CDN/WAF" hint.
- Tests: a `internal/caddy` build test asserting `peer` emits `remote_ip` and
  `client` emits `client_ip`; an e2e covering the toggle persisting.

### Phase 3 — feeds

- Data model: a `access_list_feeds` table (`id`, `access_list_id`, `kind`
  `provider`|`url`, `ref` TEXT = provider id or https URL, `directive`
  `allow`|`deny`, `as_of` TEXT). Tag fetched ranges to their feed — add a nullable
  `feed_id` to `access_list_clients`, or a `access_list_feed_ranges` table. A
  refresh replaces only that feed's ranges; untagged manual entries are never
  touched.
- `internal/services/access_list.go`: attach a feed, refresh a feed (fetch via
  `iplist`, validate via `caddy.ValidateProxyRanges`, return a preview with a diff
  and new `as_of`, persist nothing until save), remove a feed. Enforce a per-feed
  range-count bound and reject an oversized feed with a clear error. Audit all of
  it.
- `internal/api/handlers/access_lists.go` + router + route_auth: list providers
  and preview a provider/custom-URL refresh (reuse the shared `iplist` service
  path), and attach/refresh/remove a feed on a list. Admin, declared in the
  inventory.
- `internal/caddy`: expand feed ranges into the same allow/deny routes as manual
  entries, each with its directive (deny first; any allow makes the list an
  allowlist that denies all others).
- Frontend: Add-from-preset (CDN providers, applied as allow) and Add-from-URL
  (allow/deny) with `as_of`, range count, refresh and remove; warn before saving
  an empty or suspiciously narrow `peer` allow list (it can deny all traffic).

### Definition of done

All acceptance criteria met; `go run ./scripts/check` and `npm run test:e2e`
green; `CHANGELOG.md` Unreleased updated; branch pushed with a draft PR
description for a human to open.

## Evidence limits

Shipped snapshots and fetched feeds are point-in-time and drift; `as_of` and
manual refresh are the mitigation, not a guarantee of currency. A `peer`-mode
allow list is security-critical both ways — too narrow denies legitimate CDN
traffic, too wide reopens the origin-bypass it exists to prevent — so the
preview-before-apply step, the staleness date, and the empty-allow-list warning
are load-bearing.
