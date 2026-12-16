---
title: PosternProxy Documentation
type: docs
---

# PosternProxy

PosternProxy is a beta reverse proxy manager built on [Caddy](https://caddyserver.com/).
The controller is a Go binary with an embedded Vue frontend. Caddy handles
traffic, and remote nodes run a separate outbound agent. Full build bundles
include the controller, agent, custom Caddy and checksums.

Start with [Installation]({{< relref "/getting-started/installation" >}}) and review
[Beta limitations]({{< relref "/administration/beta-limitations" >}}) before deployment.

## Inside the Admin UI

{{< figure src="images/screenshots/dashboard.png" alt="PosternProxy dashboard with route counts, resource cards and upstream health" caption="The dashboard in a local example instance with an example host and access list. No live traffic is connected." >}}

Configure routes in [Proxy hosts]({{< relref "/proxy-hosts" >}}) and restrict
access with [Access lists]({{< relref "/access-lists" >}}).
For sites behind a proxy or CDN, configure each server's
[Trusted proxies]({{< relref "/trusted-proxies" >}}) to recover visitor IPs.

## Why PosternProxy?

| Capability | Current scope |
|---|---|
| HTTP proxying | Domains, upstreams, load-balancing policies, active/passive checks |
| NTLM passthrough | Legacy and off unless enabled. One upstream. IIS behavior is not verified. |
| HTTPS | Caddy-managed certificates and custom uploads; certificate access/validation limits remain |
| Traffic Forwarding | Caddy L4 TCP/UDP forwarding and SNI passthrough |
| Access control | Proxy-host IP rules and per-host rate limits |
| Response customization | Headers, system and host 502/503 pages, and optional disabled-host 503 responses |
| Multi-server | Outbound agents and persisted desired/applied configuration state |
| Config history | Proxy-host rollback; latest 100 entries listed |
| Automation | Scoped API tokens with role and CSRF enforcement |
| Nginx import | File preview and confirmed import; manual review required |
| Configuration export | Partial JSON export; not portable disaster recovery |
| Audit | Recorded management events; coverage is incomplete |
| Security events | Central refusal, sign-in, certificate and agent history; admin only |
| Access logs | Opt-in logs on each server, paging and live tail, bounded retention and optional address masking |

## Quick navigation

{{% columns %}}
- **Getting started**
  - [Installation]({{< relref "/getting-started/installation" >}})
  - [Quick start]({{< relref "/getting-started/quick-start" >}})
- **Core features**
  - [Proxy hosts]({{< relref "/proxy-hosts" >}})
  - [Certificates]({{< relref "/certificates" >}})
  - [Access lists]({{< relref "/access-lists" >}})
  - [Security events]({{< relref "/security-events" >}})
  - [Access logs]({{< relref "/access-logs" >}})
- [Trusted proxies]({{< relref "/trusted-proxies" >}})
- **Advanced**
  - [Load balancing]({{< relref "/proxy-hosts/load-balancing" >}})
  - [Multi-server]({{< relref "/multi-server" >}})
  - [System Pages]({{< relref "/system-pages" >}})
  - [API tokens]({{< relref "/access-tokens" >}})
{{% /columns %}}
