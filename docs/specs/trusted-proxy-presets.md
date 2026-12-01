# Trusted proxies: per-server configuration with provider presets

- **Status:** Proposed.
- **Size/zone:** medium–large. Security-sensitive and multi-server; introduces an
  admin-triggered outbound fetch and a schema change. Requires extra review.
- **Requested by:** the owner: trusted proxies "should be under Security, and
  maybe include known services like Cloudflare", built "with presets with a
  visible 'as of <date>' and a manual 'refresh from source' action".
- **Decisions:** candidate ADRs for (1) moving trusted-proxy configuration from
  environment into the database, (2) allowing an admin-triggered outbound fetch
  from a fixed provider allow-list, and (3) allowing an admin-supplied custom
  source URL under SSRF controls. No licensing changes.

## Motivation

Trusted-proxy ranges decide whose `X-Forwarded-For` the controller believes,
which determines the client IP used for access-list allow/deny, per-host rate
limiting, forwarded `X-Real-IP`/`X-Forwarded-For`, and request logging. Today
they live only in `POSTERNPROXY_CADDY_TRUSTED_PROXIES` — a JSON object keyed by
server ID (`{"<id>": ["CIDR"]}`) that an operator must hand-edit and restart the
controller to change. That is error-prone (editing database primary keys in an
env string), invisible in the UI, and offers no help for common fronts such as
Cloudflare whose published ranges change over time.

## Scope and boundary

Move trusted-proxy configuration into per-server database state, expose it in a
new **Security** area of the UI, and offer provider presets that an admin can
apply and refresh from each provider's authoritative published list.

In scope: per-server trusted ranges, an optional per-server client-IP header, a
built-in provider preset registry with shipped dated snapshots, a custom source
where an admin supplies their own list URL (fetched under the SSRF guards below),
an admin-triggered "refresh from source" fetch, and the UI to manage all of it.

Out of scope: automatic/background refresh on a schedule (a later phase, opt-in
only), fetching any URL that resolves to a private or internal address, and any
change to how Caddy derives the client IP beyond selecting the header and ranges.
The outbound-only agent model and single-binary controller are unchanged.

## Data model

Replace the env map as the source of truth with per-server columns on `servers`:

- `trusted_proxies` — JSON array of CIDR strings (empty = trust nothing; the
  server is edge-facing).
- `trusted_proxy_source` — `custom` (ranges typed in by hand), `custom-url` (an
  admin-supplied list URL), or a built-in provider id (`cloudflare`,
  `aws-cloudfront`, `gcp`, `fastly`). Records where the current ranges came from.
- `trusted_proxy_source_url` — the admin-supplied URL when the source is
  `custom-url`; null otherwise.
- `trusted_proxy_as_of` — timestamp of the snapshot/refresh the ranges came from;
  null for `custom` (hand-typed ranges have no source date).
- `client_ip_header` — the header Caddy reads the real client IP from; default
  `X-Forwarded-For`. Presets may set a provider-specific value (e.g. Cloudflare
  uses `CF-Connecting-IP`).

Migration: on first boot after upgrade, seed these columns from any existing
`POSTERNPROXY_CADDY_TRUSTED_PROXIES` entry for each server id, then treat the env
var as a deprecated bootstrap-only fallback (documented, still validated). Do not
silently drop an operator's existing env configuration.

## Provider preset registry

A built-in registry (code, not operator input) maps each provider id to:

- a display name,
- the authoritative list URL,
- a parser for that provider's format,
- the default client-IP header for that provider,
- a shipped **snapshot** of ranges with an `as_of` date, so a fresh install has
  working presets offline and never silently trusts an un-reviewed live list.

Authoritative sources:

- Cloudflare — `https://api.cloudflare.com/client/v4/ips` (IPv4 + IPv6).
- AWS (CloudFront) — `https://ip-ranges.amazonaws.com/ip-ranges.json`, filtered to
  the `CLOUDFRONT` service.
- Google Cloud — `https://www.gstatic.com/ipranges/cloud.json`.
- Fastly — `https://api.fastly.com/public-ip-list`.

All four built-in providers ship in the first delivery. Beyond the registry, an
admin may define a **custom source** by supplying their own list URL; it is
fetched and validated through the same path as a built-in provider, subject to
the SSRF guards in Security considerations. A custom source ships no snapshot, so
its ranges exist only after a successful fetch, and its `as_of` is the fetch time.

## Refresh from source

Refresh is always admin-triggered and never auto-applied:

1. Admin opens a server's trusted-proxy editor and picks a provider preset, or
   clicks **Refresh from source** on an already-applied preset.
2. The controller performs a single outbound GET — to the built-in provider's
   fixed registry URL, or to the admin's custom source URL after it passes the
   SSRF guards below — with a short timeout, a response size cap, and TLS
   verification.
3. The controller parses and validates the ranges (reuse `validateProxyRanges`:
   valid CIDRs, no IPv4-mapped IPv6, **refuse `0.0.0.0/0`**), and returns the new
   ranges plus a new `as_of` to the UI as a preview — it does not persist yet.
4. The admin reviews the preview (and the diff against current ranges) and saves.
   Only then are the server's `trusted_proxies`, `source`, `as_of`, and header
   written, audited, and the server's Caddy config re-synced.

Shipped snapshots let an admin apply a preset with no network access; refresh is
how they bring it current.

## UI

- A new **Security** navigation group gathers trusted proxies and Access Lists
  (same visitor-IP-trust domain); other security pages may join later.
- **Trusted Proxies** page (admin-only): lists each server with its source,
  `as_of`, range count, and client-IP header; empty state reads "edge-facing — no
  upstream proxy trusted".
- Per-server editor (reachable from the Security page and the Servers edit modal):
  preset picker, **Refresh from source** with the previewed ranges and new date,
  manual CIDR entry/edit, and the client-IP header (auto-set by a preset, editable).
  Applying or refreshing a preset shows the `as_of` prominently and requires an
  explicit Save.

## Backend and translation changes

- `CaddySyncService` reads each server's trusted ranges and client-IP header from
  the database instead of the parsed env map.
- `internal/caddy` generalizes the currently hardcoded
  `client_ip_headers = ["X-Forwarded-For"]` to the per-server header; default and
  existing behavior are unchanged when the header is `X-Forwarded-For`.
- New admin routes (declared in the route-auth inventory): read/update a server's
  trusted-proxy config, and a preview/refresh endpoint that fetches and validates a
  provider list without persisting. All admin-only, audited.

## Security considerations

- Admin-only, audited (actor, IP, before/after), like other privileged changes.
- Never auto-apply fetched ranges; the admin reviews and saves. No background
  refresh in this spec.
- Built-in providers fetch only their fixed registry hosts. A custom source URL
  is admin-supplied, so it is fetched only after SSRF validation: `https` only;
  resolve the host and reject any non-global destination — loopback, RFC1918,
  carrier-grade NAT, link-local (including the `169.254.169.254` and `fd00::/8`
  metadata ranges), unique-local IPv6, and multicast; re-check the address the
  client actually connects to so DNS rebinding cannot slip past the resolve-time
  check; and do not follow a redirect to a rejected address. Enforce the same
  timeout, response-size cap, and TLS verification on every fetch.
- Keep refusing `0.0.0.0/0` and invalid CIDRs on every path (manual, preset,
  refresh). A stale or hostile list must not widen trust silently — the `as_of`
  date is shown so operators can judge freshness.
- Send no user or deployment data in the outbound request (generic client, no
  identifying headers).

## Acceptance criteria

1. A server's trusted proxies, source, `as_of`, and client-IP header persist in the
   database and survive restart; an existing `POSTERNPROXY_CADDY_TRUSTED_PROXIES`
   entry is migrated once and no longer required.
2. Setting ranges (manual or preset) regenerates that server's Caddy config with
   `trusted_proxies`/`trusted_proxies_strict` and the selected `client_ip_headers`;
   access-list matching, rate-limit keys, and forwarded IPs use the resulting client
   IP. Clearing ranges returns the server to edge-facing (no trusted proxies).
3. Applying a built-in provider preset offline uses its shipped snapshot and shows
   the `as_of`. **Refresh from source** — for a built-in provider or a custom
   source URL — fetches the live list, previews the new ranges and date without
   persisting, and only writes on explicit Save.
4. Every path rejects invalid CIDRs and `0.0.0.0/0`. The refresh endpoint rejects a
   custom URL that is non-`https` or resolves to a private/internal address, a
   non-provider host for a built-in source, an oversized response, or an
   unparseable body — surfacing a clear error and leaving stored config unchanged.
5. The UI shows per-server source, `as_of`, range count and header; the Security
   group contains Trusted Proxies and Access Lists; non-admins cannot reach either
   the pages or the routes.
6. Changes are audited. `go run ./scripts/check` and the browser suite pass.

## Phasing

Build order within the first delivery, which targets all four providers plus the
custom source:

1. Schema + migration from env; per-server read path in sync and `internal/caddy`
   (header generalized); manual CIDR UI under a new Security page. Behavior parity
   with today for already-configured servers.
2. Preset framework with all four built-in providers — shipped snapshots, `as_of`,
   per-provider client-IP headers (including Cloudflare's `CF-Connecting-IP`), and
   admin-triggered **refresh from source**.
3. Custom source URL with the SSRF guards above.

Later, optional: opt-in scheduled refresh with review-before-apply — only if wanted.

## Evidence limits

Shipped snapshots are point-in-time and will drift; the `as_of` date and manual
refresh are the mitigation, not a guarantee of currency. This feature decides
which upstreams are trusted to assert client identity; a misconfigured trust list
is a security regression, so the review-before-apply step and the `0.0.0.0/0`
refusal are load-bearing and must not be weakened for convenience.
