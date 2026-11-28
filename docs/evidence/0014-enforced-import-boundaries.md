# Evidence: ADR 0014 — Enforced package import boundaries

- **ADR:** [../adr/0014-enforced-import-boundaries.md](../adr/0014-enforced-import-boundaries.md)

## 2026-11-28: boundaries test introduced

- **Revision:** `f7c611e` (master, #17); the record was renumbered from a duplicate `0010` on 2026-11-28.
- **Implementation:** `internal/architecture/boundaries_test.go` parses the direct imports of every production file under `internal/` and `cmd/` and fails on a forbidden cross-layer edge.
- **Tests:** `TestImportBoundaries`; negative-tested by adding an existing edge to the forbidden list and confirming the guard fails, then reverting.
- **Command and result:** `go run ./scripts/check -go` — all checks passed.
- **Confirmed:** the rules match the current dependency direction, so the check is green on introduction.
- **Contradicted:** none observed.
- **Not tested or built:** the agent/controller binary split is intentionally not encoded (the agent binary pulls `internal/caddy` via `internal/installer`).
- **Owner follow-up:** none.
