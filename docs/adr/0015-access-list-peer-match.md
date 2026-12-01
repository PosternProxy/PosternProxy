# 0015. Access lists may match the connection peer when locking an origin to a CDN

- **Status:** Proposed
- **Date:** 2026-11-30
- **Deciders:** Michael (owner)
- **Topics:** security, identity, routing
- **Amends:** [0007](0007-client-identity-model.md) decision 2, for access-list matching only

## Context

ADR 0007 derives a visitor IP and applies it to host IP rules. That is correct
for "who is the visitor" and wrong for origin lockdown. When the CDN is also a
trusted proxy, Caddy's `client_ip` matcher sees the end user, so an allow list
of the CDN's ranges matches nobody and locks the site. The socket peer is the
CDN edge. The owner asked for that lockdown: only the CDN proxy may connect,
and everyone else is denied. CDN ranges also change, so hand-maintained rules
go stale.

## Decision

1. An access list has a match mode. `client` (the default) keeps ADR 0007: the
   list matches the trusted visitor IP. `peer` matches the socket peer and does
   not honor trusted proxies.
2. `peer` applies only to that list's allow/deny rules. Rate-limit keys,
   forwarded client headers, and logs stay on the visitor IP from ADR 0007.
3. A list's rules may be filled from the shared provider registry or from an
   admin-supplied https URL, stored as a feed. A refresh previews ranges and an
   as-of date and persists only when an admin saves. Refresh replaces that
   feed's ranges and does not touch hand-entered rules.
4. Feeds reject `0.0.0.0/0`, invalid CIDRs, non-https URLs, addresses that are
   not public, and more than 10,000 ranges. There is no background refresh.

## Consequences

- Easier: an origin can require traffic to arrive from a CDN edge without
  giving up real client IPs for logging and rate limits.
- Harder: a `peer` allow list is a hard lockout when the ranges are wrong, and
  a stale feed is not corrected until someone refreshes it. The editor warns
  before saving a `peer` allow list and shows the as-of date.
- Now a rule: do not use `client_ip` for origin lockdown. The check is the
  access-list matcher test (`peer` emits `remote_ip`, `client` emits `client_ip`).

## Evidence

[../evidence/0015-access-list-peer-match.md](../evidence/0015-access-list-peer-match.md)
