# Maintainability & accepted exceptions (MT-5 / MS-2 / SE-6)

The debt record the `measure` and `garden` passes read. Each accepted exception
has a scope, why it was accepted, and the **condition that triggers review** — so
an exception cannot quietly age past its justification. Recording an exception
here is not approval to add more; it is the agreement to revisit this one.

> The review triggers below were **confirmed by the owner (Michael) on 2026-11-28**,
> drafted during the first Level-4 measure/garden pass. A trigger is the agreed
> condition to revisit an exception; meeting it renews or repays the exception, it
> does not waive the decision.

## Accepted exceptions

| # | Exception | Scope | Why accepted | Review trigger (confirmed 2026-11-28) | Owner |
|---|---|---|---|---|---|
| 1 | gosec `#nosec` annotations (41 sites) | Individual annotated lines across `internal/`, `cmd/` | Each is an intentional, per-site finding with an inline justification (e.g. a path within the server's own certificate store, not request input) | Re-review the full set on any `gosecVer` bump in `scripts/check`, **or** when the count exceeds 60; spot-check 5 at each security review | Michael |
| 2 | gosec `G104` excluded | The whole gosec run (`-exclude=G104` in `scripts/check`) | G104 fires on every deferred `Close`/`io.Copy` and drowns real findings | Revisit if an unchecked-error defect escapes to a merge, **or** if gosec gains granular G104 scoping that would let us re-enable it narrowly | Michael |
| 3 | gitleaks allowlist | `.gitleaks.toml` — one disposable self-signed cert/key used only by the e2e suite | Test-only material, never a live secret | Review on **any** addition to the allowlist; it should remain a single entry | Michael |
| 4 | Complexity floor `maxComplexity = 24` | `scripts/check` gocyclo ceiling | The three functions at 24 (`RestorePortable`, `installSystemdAgent`, `installWindows`) are flat orchestration — long but not complex; further extraction trades readability for the metric | Lower only if a feature refactor naturally simplifies one of them; do not run a dedicated round to force it. Raising it needs a recorded reason here | Michael |
| 5 | JWT secret as single root of trust (SE-1 residual, **important**) | The JWT secret signs access tokens **and** derives the AES-256-GCM KEK for all data at rest (PBKDF2; `internal/security/encrypt.go`) — see `docs/security.md` | Accepted for the single-operator, self-hosted model: one secret to protect and back up | **Dated (SE-6):** a security review by **2027-05-31** (semi-annual), and a **mandatory** review before any multi-tenant/hosted offering or a key-rotation feature (rotating the secret currently makes encrypted records unrecoverable) | Michael |

## Notes

- Exceptions 1–3 are harness/scanner acceptances; 4 is a maintainability ceiling;
  5 is a security residual carrying its own SE-6 clock (review due 2027-05-31).
- When an exception's trigger fires, revisit it here: either renew it with a fresh
  condition (and why) or repay it and delete the row. The `garden` pass flags rows
  whose review condition has arrived.
- This record measures debt; it does not authorize deferral, risk acceptance, or
  renewal — those remain the owner's explicit decision.
