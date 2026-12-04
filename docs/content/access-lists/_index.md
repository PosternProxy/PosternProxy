---
title: Access Lists
weight: 70
---

# Access Lists

Access lists control who can reach a proxy host using IP-based
allowlisting / blocklisting.

## Creating an access list

1. Click **Access Lists** in the sidebar
2. Click **+ Add Access List**
3. Give the list a **Name**
4. Add one or more **Client Rules**
5. Click **Create**

## Client rules (IP rules)

Each rule has three fields:

| Field | Description |
|---|---|
| **Address** | IPv4/IPv6 address or CIDR range (e.g. `10.0.0.0/8`, `192.168.1.50`) |
| **Directive** | `allow` or `deny` |
| **Order** | Sort order for the rule |

Explicit `deny` rules are enforced first (those IPs are always blocked). If any
`allow` rules are present, they form an allowlist: any client not in the allowlist
receives `403 Forbidden`.

### Example: allow internal network only

| Address | Directive |
|---|---|
| `10.0.0.0/8` | allow |
| `172.16.0.0/12` | allow |
| `192.168.0.0/16` | allow |

With these `allow` rules, any address outside the listed ranges is denied.

## Assigning an access list to a proxy host

1. Open the Add/Edit Proxy Host modal
2. Select the access list from the **Access List** dropdown on the basic host form, or on the **SSL** tab

A proxy host can only be assigned one access list at a time. Access lists can be
reused across multiple proxy hosts.

## Match mode

Each list matches one of two addresses:

| Mode | Matches | Use it when |
|---|---|---|
| **Client identity** (default) | The visitor IP, after trusted proxies are applied | Rules are about who the visitor is |
| **Connection source** | The socket peer, ignoring trusted proxies | Only a CDN or WAF edge may connect to the origin |

Connection source is the origin-lockdown mode. A client-identity allow list of
CDN ranges matches nobody once that CDN is a trusted proxy, because the visitor
IP is the end user, not the edge. A connection-source allow list of those same
ranges admits the edge and denies a direct connection from anywhere else.
Trusted proxies still recover the real client IP for logging and rate limits.

An allow rule in connection-source mode denies every other connection. A wrong
list can take the host offline. The editor warns before saving one.

## Feeds

Rules can also come from a built-in CDN preset (Cloudflare, AWS CloudFront,
Google Cloud, Fastly) or an `https` URL that publishes one CIDR per line.
Presets that ship an offline snapshot can be applied without a fetch; **Refresh**
downloads the current list and shows a preview. Nothing is stored until you
save. Refresh replaces only that feed's ranges and leaves manual rules alone.
The as-of date is the date of the snapshot or the refresh. A feed larger than
10,000 ranges is refused. Custom URLs must be `https` and must not resolve to a
private or internal address.

## How it works in Caddy

Client identity uses Caddy `client_ip` matchers. Connection source uses
`remote_ip` matchers. Denied requests receive a `403 Forbidden` response before
reaching the upstream. Deny rules run first. Any allow rule turns the list into
an allowlist that denies everyone else. Feed ranges use the feed's own allow or
deny directive.

## Notes

- Client identity uses the verified visitor address. With no trusted proxy, that
  is the immediate connection peer. Behind a proxy, set the per-server ranges on
  the Trusted Proxies page under Security. Management
  `POSTERNPROXY_TRUSTED_PROXIES` remains separate.
- Deleting an access list assigned to one or more proxy hosts will succeed — the
  database clears the host association (`ON DELETE SET NULL`) and reconciliation
  removes the restriction. Review affected hosts before deleting a list.

## Not yet available

HTTP Basic Authentication (username/password protection) on access lists is
planned but not yet implemented; access lists currently enforce IP rules only.
