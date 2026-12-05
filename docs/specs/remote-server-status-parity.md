# Remote-server status parity

- **Size:** Medium. Agent protocol addition plus controller merge and shared
  probe extraction. Touches a high-security path (the agent wire protocol).
- **Status:** Built and verified locally; not deployed.
- **Agreed by:** Michael: "Yes, proceed" — approving the recommended defaults for
  the three design decisions below.
- **Goal (operator-facing):** Every status check the controller runs against its
  own hosts also runs against hosts on remote agents, and the admin sees the same
  status in each page whether a host is on the local server or a remote agent.
- **Architecture:** ADRs 0001 (Caddy data plane), 0004 (outbound-only agent),
  0008 (config reconciliation), 0009 (certificate isolation), 0014 (import
  boundaries). Extends `local-server-status.md`. No licensing, provisioning, or
  certificate-issuance changes.

## Problem

The controller runs two status checks, both local-only:

1. **TLS readiness** — `TLSProbeService` dials the local Caddy HTTPS listener
   (`127.0.0.1:443`), reads the served leaf, and reports valid / pending / failed
   plus expiry per domain. Its host query hardcodes `server_id = 1`, so it only
   ever covers controller-hosted proxy, redirection, and parked (dead) hosts.
   Served at `GET /api/health/tls`, keyed by `(resource_type, host_id)`.
2. **Upstream health** — `HealthService` polls the local Caddy admin
   `/reverse_proxy/upstreams` endpoint and maps observed request/failure counters
   to healthy / unhealthy / unknown. Served at `GET /api/health/upstreams`, keyed
   by upstream `address`.

Agents report only `StatusPayload` (Caddy version, uptime, route count) and
`HealthReportPayload` (CPU / mem / disk, currently discarded after logging). No
message carries TLS or upstream status. Consequently, for any host assigned to a
remote server the controller has no status to show, and the admin is told to SSH
into the node and read `journalctl -u caddy`. The status columns in the proxy,
redirection, and parked-host pages are effectively blank for remote hosts.

## Parity requirement

For each resource type the controller checks locally, the agent must perform the
**same** check against its own local Caddy and report the result, and the
controller must merge those results so the API responses and the UI are identical
in shape and meaning regardless of which server hosts the resource:

| Resource         | Local check today            | Must also run on agent |
| ---------------- | ---------------------------- | ---------------------- |
| Proxy host       | TLS readiness + upstream health | yes                 |
| Redirection host | TLS readiness                | yes                    |
| Parked/dead host | TLS readiness                | yes                    |

The admin-facing contract does not change: same `TLSStatusBadge`, same
upstream-health indicator, same states and detail strings. A remote host shows
green/amber/red for the same reasons a local host does.

## Design

### 1. Extract the probe logic to shared `internal/` packages

`scripts/check` and AGENTS.md forbid duplicating functions across the two `cmd/`
binaries. The pure, DB-independent probe logic must move so both the controller
and the agent import one implementation:

- The per-domain TLS handshake-and-evaluate function (`probe(addr, domain)` and
  the `TLSProbe*` state constants and structs in `internal/services/tls_probe.go`)
  becomes a shared helper. The DB-backed target discovery (`httpsTargets`) stays
  controller-side; the agent derives its targets from the config it already holds
  (see §4).
- The counter-to-state mapping (`upstreamStatus`) and the `UpstreamHealth` struct
  move to a shared helper so the agent classifies upstreams identically.

Respect the ADR 0014 import boundaries — the shared package must sit at a layer
both binaries may import, with no new forbidden cross-layer edge.

### 2. Stop hardcoding `server_id = 1`

The TLS cache and the upstream cache must be keyed by server:

- TLS: `(server_id, resource_type, host_id)`.
- Upstreams: `(server_id, address)` — addresses can repeat across servers.

The controller's local probe writes under the controller's own server id; agent
reports write under the reporting agent's server id. `/health/tls` and
`/health/upstreams` return the union across all servers.

### 3. New agent → controller messages

Add to `internal/agent/protocol.go`, reusing the existing per-item shapes so the
frontend model is unchanged:

- `KindTLSReport` + `TLSReportPayload { ServerID int64; Domains []TLSProbeStatus }`
- `KindUpstreamReport` + `UpstreamReportPayload { ServerID int64; Upstreams []UpstreamHealth }`

(These may be folded into a single `KindObservedStatus` envelope if preferred; the
two-message split keeps each cache update independent.)

The agent sends a report on connect, then on the existing heartbeat cadence, and
in response to `KindHealthCheck`.

### 4. Agent target discovery (no new agent-side database)

The agent already receives the full Caddy config and custom certs via
`ConfigFullSyncPayload` / `ConfigPatchPayload` (ADR 0008). The agent derives the
domains and upstream addresses to probe from the config it just applied — it does
not gain a database or a copy of the host tables. To key reports back to
`(resource_type, host_id)` the controller must include a lightweight target
manifest (resource type, host id, domains) in the sync payload, since the applied
Caddy JSON alone does not carry PosternProxy host ids. This manifest addition is
part of this change and must preserve certificate isolation (ADR 0009): it carries
identifiers and domains only, never key or certificate material.

### 5. Controller merge

Add `onTLSReport` and `onUpstreamReport` callbacks alongside `onStatus` in
`internal/agent/hub.go` (`handleAgentMessage`) and wire them in
`internal/app/app.go`. Each callback writes into the server-keyed caches from §2.
The hub already scopes a connection to an authenticated `ac.serverID`; the merge
**must use the connection's server id and ignore any `ServerID` in the payload**,
so one agent cannot report status for another server.

### 6. Liveness and staleness

A local cache entry is always current; a remote entry is only as fresh as the last
heartbeat. Mirroring the existing "unknown, not healthy" rule in `health.go`:

- Each merged entry carries `server_id` and `checked_at` (both caches already have
  or will have these).
- When an agent is disconnected or its last report is older than a staleness
  threshold, its hosts must present as **unknown/stale**, never as a stale green.
  The UI distinguishes "checked and healthy" from "not heard from recently."

### 7. Frontend

The display contract is unchanged. `useTLSStatus` already keys by
`(resource_type, host_id)` without filtering on server, and views are already
scoped to the active server context, so remote entries surface automatically once
the API includes them. Required work is limited to:

- Confirming no view implicitly assumes status is local-only.
- Surfacing the stale/unknown state from §6 in the existing badge and
  upstream-health indicator (same component, added state — no per-server branch).

No new per-server conditional rendering: the admin sees one status system.

## Security

This modifies the agent wire protocol — a high-security path per AGENTS.md.

- Reports are **read-only telemetry**: status, expiry, detail strings, and
  observed counters only. No certificate or key material crosses the wire beyond
  what config sync already sends.
- Server attribution comes from the authenticated connection, never the payload
  (§5).
- Inbound report payloads are size-bounded and their domain/address counts
  validated; malformed reports are dropped and logged, not applied.
- Detail strings are treated as untrusted agent-supplied data at the API boundary
  and on render.

## Scope boundaries

- Preserve the outbound-only agent model (ADR 0004): no new inbound connection to
  the agent; reports ride the existing WebSocket.
- Preserve certificate isolation (ADR 0009): the agent probes its own local
  listener and reports status; it does not gain access to other servers' certs.
- No change to certificate issuance, provisioning, or where certs are stored.

## Acceptance criteria

1. For a proxy, redirection, or parked host on a remote agent, the controller's
   `/health/tls` response includes an entry keyed by `(resource_type, host_id)`
   with the same states and expiry semantics as a local host, and the matching
   page shows the same TLS badge it shows for a local host.
2. For a proxy host on a remote agent, `/health/upstreams` includes its upstreams
   with the same healthy / unhealthy / unknown semantics as local upstreams.
3. The agent runs the identical probe/classification logic as the controller
   (shared `internal/` code, not a reimplementation), for every resource type the
   controller checks locally.
4. A report is attributed to the reporting connection's authenticated server; a
   payload claiming another server id does not affect that other server.
5. When an agent is disconnected or its report is stale, its hosts show
   unknown/stale, never a stale healthy state.
6. No certificate or key material is added to any agent → controller message.
7. `go run ./scripts/check` passes (Go: gofmt, vet, staticcheck, complexity,
   tests, gosec, govulncheck, gitleaks; frontend: type-check, lint, build, audit).
   New table-driven tests cover the shared probe/classification helpers, the
   server-keyed merge, payload attribution (ignoring payload server id), and the
   staleness transition.

## Decisions (agreed)

1. **Cadence:** reports piggyback on the existing 30s agent heartbeat (and the
   on-demand health check), not a separate TLS cadence.
2. **Message shape:** two separate messages, `KindTLSReport` and
   `KindUpstreamReport`, so the two caches update independently.
3. **Staleness:** a remote server whose last report is older than 90s has its
   hosts reported as "unknown". Fixed for now, not a per-deployment setting.

## Implementation notes

- Shared check logic lives in the new leaf package `internal/probe`
  (`TLS`/`HostTLS` and `Upstream`); the controller services and the agent both
  import it, and `internal/architecture/boundaries_test.go` confirms no ADR 0014
  edge is crossed.
- The controller includes the TLS-probe target manifest (`resource_type`,
  `host_id`, `domains`) in the full-sync payload. Every config change to a remote
  server is delivered as a full sync — host create/update/delete and reconnect
  all route through `syncServers` → `CaddySyncService.SyncServer` →
  `applyServer`, whose only message to an agent is `KindConfigFullSync`. The
  `KindConfigPatch`/`KindConfigDelete` messages are defined and handled by the
  agent but are never sent to a remote agent by the controller. So the manifest
  is rebuilt and resent on every remote change; it cannot go stale under the
  current delivery model. If a controller-side patch path for remote servers is
  ever added, it must also refresh the manifest (or the agent must re-request it).
- Upstream reports need no manifest — the agent classifies whatever its local
  Caddy `/reverse_proxy/upstreams` returns.

## Verification

`go run ./scripts/check` passed (Go and frontend halves). New tests cover the
shared probe/classifier, the per-server merge, report attribution to the
authenticated connection (ignoring any server id in the payload), and the
staleness transition to "unknown". Deployment is outside this change.
