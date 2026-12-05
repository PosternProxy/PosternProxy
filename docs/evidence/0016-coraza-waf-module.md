# Evidence: ADR 0016 — Coraza WAF module and ruleset distribution

- **ADR:** [../adr/0016-coraza-waf-module.md](../adr/0016-coraza-waf-module.md)
- **Spec:** [../specs/coraza-waf-mvp.md](../specs/coraza-waf-mvp.md)

## 2026-12-05: decision recorded, no implementation yet

- **Status of the ADR:** Proposed. Nothing is built. This record exists so the
  ADR's evidence link resolves and to hold results when the MVP lands.
- **Pending:** the Coraza MVP in [../specs/coraza-waf-mvp.md](../specs/coraza-waf-mvp.md).
  When implemented, record here: the pinned `coraza-caddy` and CRS versions; the
  artifact-verifier output proving the module and version are present;
  `go run ./scripts/check` and `npm run test:e2e` results; the byte-identical
  generated-config test for the disabled default; and a blocking-mode probe (for
  example a path-traversal signature) rejected while a benign request is allowed.
