# 0017. Validator and serving roles are decoupled via controller-orchestrated BYO-CSR issuance

- **Status:** Proposed
- **Date:** 2026-12-06
- **Deciders:** Michael (owner)
- **Topics:** security, certificates, multi-server, agent-protocol
- **Extends:** [0004](0004-outbound-only-agent.md) (all orchestration stays controller-mediated over existing outbound agent channels), [0009](0009-certificate-isolation.md) (per-server certificate isolation and key-safe staging), and [0008](0008-config-reconciliation.md) (reconciled challenge routes and certificate activation)

## Context

In enterprise and split-horizon-DNS deployments, internal proxy nodes serve applications to private clients and cannot receive inbound HTTP-01 connections from a public ACME endpoint, while one or more internet-facing edge nodes can answer HTTP-01 challenges because external DNS (often a wildcard record such as `*.example.com`) resolves to them.

Coupling validation and serving on the same Caddy instance prevents managed TLS on internal nodes whenever DNS-01 is unavailable. Relaying private keys from an edge validator to internal nodes would weaken ADR 0009's isolation guarantee, and letting agents talk directly to each other would violate ADR 0004's outbound-only model.

## Decision

1. **Decouple validation, orchestration, and serving into three roles.** The **controller** holds the ACME account (encrypted at rest with AES-256-GCM) and drives RFC 8555 HTTP-01 orders using `golang.org/x/crypto/acme` (already in the Go module graph, adding zero new dependencies). The **validation node** answers transient HTTP-01 tokens on `:80`. The **serving node** terminates TLS for clients.
2. **Preserve serving-node key custody (BYO-CSR).** The serving node generates its own ECDSA P-256 private key and PKCS#10 CSR locally (`generate_csr` → `csr_result`). Only the public CSR travels to the controller, and only the public signed certificate chain travels back (`CertFile` with `provenance: "managed"` and empty `key_pem`). The serving node pairs the signed chain with its local key and stages both through `internal/certstore` under the ADR 0009 runtime contract. Private keys never reach the validator and are never transmitted over the agent channel.
3. **Keep all coordination outbound-only through the controller.** No agent-to-agent channel and no controller-dials-in path are introduced. The controller sends scoped `acme_challenge` commands (`present` / `clean`) over the validator's existing outbound WebSocket and tracks active challenges in reconciliation (`BuildFullConfig`) so concurrent syncs preserve in-flight tokens and cleanup or reconnects never leave stale challenge routes behind.
4. **Scope the validator strictly to the challenge path.** The validator exposes only `GET /.well-known/acme-challenge/<token>` on `:80` for the exact hostname and token during an active order; it never terminates TLS for or proxies the target hostname.
5. **Disable local auto-HTTPS certificate management on `remote`-mode serving nodes.** Generated Caddy config sets `automatic_https.disable_certificates: true` on `remote`-mode servers so the serving node relies solely on controller-delivered certificates and never contacts ACME itself. Domains already hosted at the moment a server switches to `remote` are the exception: Caddy keeps managing each one until its managed certificate is issued, because disabling local certificates immediately would interrupt HTTPS. Domains added after the switch never use local ACME.
6. **Degrade gracefully and protect CA rate limits.** Renewal polls RFC 9773 ACME Renewal Information (ARI) when supported by the CA (falling back to 30 days remaining or one-third of lifetime) and sends `replaces` on renewal orders so Let's Encrypt grants renewal rate-limit exemptions. If the validator is offline or an order fails, the existing active certificate stays staged and serving while `renewal_pending` is recorded, retries follow exponential backoff (`5m → 15m → 1h → 6h → 24h`) plus CA `Retry-After` headers (with account-wide pausing on global 429 limits), failed multi-SAN orders deactivate unattempted authorizations, and pending node-local CSR keys are reused across retries.

## Consequences

- Easier: internal and split-horizon-DNS servers obtain and renew public ACME certificates without inbound internet exposure or DNS-01 API credentials; private keys never leave their serving node.
- Harder: the controller assumes outbound internet access to the ACME directory and centralises ACME account-key and rate-limit responsibility; remote renewal depends on validator reachability during the renewal window.
- Now a rule: managed certificates must never carry private key material over the controller→agent channel; validator nodes must never serve or terminate TLS for delegated sites outside the transient `:80` challenge path.

## Evidence

Implemented per [../specs/distributed-cert-manager.md](../specs/distributed-cert-manager.md) in `internal/acmeclient/`, `internal/certstore/managed.go`, `internal/caddy/acme_challenge.go`, `internal/agent/`, `cmd/posternproxy-agent/cert_manager.go`, and `internal/services/cert_manager*.go`, verified by unit, integration (key-custody wire audit + mock RFC 8555 ACME server), and Playwright tests.
