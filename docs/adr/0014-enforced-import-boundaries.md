# 0014. Package import boundaries are enforced by an architecture test

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Michael (owner)
- **Topics:** architecture, security, maintainability

## Context

The controller is a single Go binary layered across `internal/` packages: pure
domain models, foundation helpers (auth, security, crypto, config), a services
layer, the HTTP API, and a composition root that wires them together. The
layering held by convention only. Nothing stopped a future change from, say,
importing `internal/services` into `internal/models` or reaching into
`internal/api` from a service, which would invite import cycles and let web or
request concerns leak into the domain and foundation packages.

## Decision

The intended layering is now a committed rule, verified by a dependency-free
architecture test (`internal/architecture/boundaries_test.go`) that parses the
direct imports of every production file under `internal/` and `cmd/` and fails
on any forbidden edge:

1. `internal/models` stays pure domain — it may not import the services, API,
   auth, caddy, provisioner, installer, or composition-root packages.
2. Foundation packages (`internal/auth`, `internal/security`,
   `internal/certstore`, `internal/config`) may not import the services, API, or
   composition-root packages.
3. `internal/services` may not import the API or composition-root packages.
4. `internal/api` and `internal/api/handlers` may not import the composition
   root.
5. `internal/api` and its subpackages may be imported only by the composition
   root (`internal/app`) and by the API packages themselves.
6. `internal/app` may be imported only by the `cmd/posternproxy` binary.

The rules describe the dependency direction that already holds, so the check is
green on introduction. Test files are exempt; they legitimately assemble layers
to exercise them.

## Consequences

- Easier: the dependency direction is stable and machine-checked, so cycles and
  layering regressions fail in CI rather than during review.
- Harder: a genuinely new dependency direction now requires editing the rules
  (and this record), which is the intended friction for an architectural change.
- The agent/controller binary split is deliberately not encoded here: the agent
  binary pulls `internal/caddy` through `internal/installer` for local Caddy
  builds, which is legitimate shared code, not a boundary violation.

## Evidence

`internal/architecture/boundaries_test.go` passes under `go run ./scripts/check`.
Import direction derived from `go list -deps` across `internal/...` and
`cmd/...`. See [../evidence/0014-enforced-import-boundaries.md](../evidence/0014-enforced-import-boundaries.md).
