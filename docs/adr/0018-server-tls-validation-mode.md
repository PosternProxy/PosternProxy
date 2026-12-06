# 0018. Per-server TLS validation mode uses an extensible enum defaulting to self

- **Status:** Proposed
- **Date:** 2026-12-06
- **Deciders:** Michael (owner)
- **Topics:** architecture, certificates, configuration, api
- **Extends:** [0003](0003-sqlite-forward-migrations.md) (forward-only migration with safe defaults), [0017](0017-distributed-cert-issuance-byo-csr.md) (validator/serving split)

## Context

Most single-server and directly internet-facing deployments validate their own domains via local Caddy ACME. Multi-server split-horizon-DNS deployments need internal servers to delegate HTTP-01 validation to a selected edge node, and future versions will add DNS-01 validation as another option.

Representing delegation as a boolean would require another schema redesign when DNS-01 arrives, and changing default behavior for existing servers would risk regressing working single-server deployments.

## Decision

1. **Model validation mode as a per-server enum column (`tls_validation_mode`) with nullable `validator_server_id` and opt-in `tls_cert_grouping`.** Migration `012_server_tls_validation.sql` adds `tls_validation_mode TEXT NOT NULL DEFAULT 'self'`, `validator_server_id INTEGER`, and `tls_cert_grouping TEXT NOT NULL DEFAULT 'per_domain'` to `servers`, leaving all existing rows in `self` / `per_domain` mode.
2. **Support `self` and `remote` in v1, leaving room for future variants (such as `dns01`).**
   - `self`: the server validates its own domains directly via local Caddy ACME. Generated Caddy config is byte-identical to pre-feature output, and the controller performs zero ACME activity for `self`-mode fleets.
   - `remote`: the server delegates HTTP-01 validation to `validator_server_id`. Certificate grouping defaults to `per_domain` (isolating DNS/validation failures per domain) with an opt-in `per_host` mode that issues one shared multi-SAN certificate per host (up to 100 SANs) while preserving existing issued SANs during zero-downtime SAN edits.
3. **Enforce strict validator graph invariants.** Changes are admin-only (`PUT /api/servers/{id}/tls-validation`) and audited with actor, IP, and before/after state. In `remote` mode, `validator_server_id` must name an existing, distinct managed server that is not itself in `remote` mode (no validator chains in v1). Servers referenced as validators cannot be deleted or switched to `remote` mode until dependents are reassigned.

## Consequences

- Easier: existing single-server and self-validating fleets keep byte-identical generated config with zero migration risk; adding DNS-01 later is an enum variant rather than a schema rewrite.
- Harder: v1 scopes validation mode per server rather than per host; per-host overrides and validator chaining remain future work.
- Now a rule, with its check: `self` mode must produce byte-identical Caddy config (`TestBuildFullConfig_SelfModeByteIdentical`) and zero controller ACME requests (`TestCertManager_SelfModeDoesZeroACMEActivity`).

## Evidence

Implemented per [../specs/distributed-cert-manager.md](../specs/distributed-cert-manager.md) in `internal/database/migrations/012_server_tls_validation.sql`, `internal/models/server.go`, `internal/services/tls_validation.go`, `internal/api/handlers/server_tls_validation.go`, and `frontend/src/components/ServerTLSValidationModal.vue`.
