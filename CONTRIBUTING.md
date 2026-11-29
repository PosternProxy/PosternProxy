# Contributing to PosternProxy

This is the working guide for making a change here — a new feature or a bug fix.
It encodes the project's own discipline so it holds whether or not you use any
agent tooling: the rules live in [`AGENTS.md`](AGENTS.md), the gate is one
command, and every non-trivial change leaves a short paper trail (spec, decision,
evidence) behind it.

> **If you drive this with Claude + the Agent804 plugin**, the skills named in
> parentheses below automate each step. The plugin is optional — this document is
> the manual equivalent, and nothing in the repo depends on it.

## Ground rules

- **`master` is protected.** Branch off it; never commit to it directly. A human
  opens every pull request — agents prepare the branch and a draft, they do not
  open PRs. The gate enforces this: `go run ./scripts/check` fails on a protected
  branch with uncommitted changes (override with `POSTERNPROXY_ALLOW_MASTER=1`).
- **One gate for everything:** `go run ./scripts/check`. It runs gofmt, vet,
  staticcheck and gosec (for both Linux and Windows), govulncheck, gitleaks,
  gocyclo, the file-size and instruction-budget limits, the ADR-numbering check,
  and the full test suite — then the frontend pipeline. A green run locally is
  exactly what CI enforces. Scope it with `-go` / `-frontend`, speed it with
  `-fast` (skips network-fetched tools), harden it with `-race`.
- **Small, focused changes.** Update docs and `CHANGELOG.md` in the *same* change
  as the behavior they describe.
- **Know the high-risk zones.** Anything touching **agents, provisioning, auth,
  licensing, or multi-server** behavior gets extra scrutiny, usually needs an ADR,
  and must preserve the dual-licensing model and the outbound-only agent model.

## Pick the path by size and risk

| Change | Path |
|---|---|
| Typo, small internal fix, refactor with no behavior change | **Fast path** |
| New feature, changed behavior, new endpoint, anything in a high-risk zone | **Feature path** |
| Bug fix | **Bug-fix path** (a feature path trimmed to the reproduction) |

---

## Feature path

### 1. Agree what "done" means — write a spec (`spec`)
Create `docs/specs/<feature>.md` before writing code. Capture the acceptance
criteria, scope and **out of scope**, security requirements, and which ADRs apply.
Use [`docs/specs/ntlm-passthrough.md`](docs/specs/ntlm-passthrough.md) as the
template — note its `Size` / `Zone` / `Status` / `Agreed by` header. The spec is
agreed with the owner before implementation; it is the thing you check the result
against, not a formality.

### 2. Record the decision if it's architectural (`decide`)
If the change makes a hard-to-reverse choice (a new dependency, a protocol, a data
format, a trust boundary), add an ADR in `docs/adr/` at the **next number** —
follow the format in [`docs/adr/0014-...md`](docs/adr/0014-enforced-import-boundaries.md)
(`Status` → `Context` → `Decision` → `Consequences` → `Evidence`). Status starts
`Proposed` and becomes `Accepted` when the owner agrees. The `adr` check fails the
build on a duplicate or non-sequential number, so the numbering stays honest.

### 3. Implement on a branch
Follow the rules in [`AGENTS.md`](AGENTS.md) (security, DRY, Go/Vue style, AI code
hygiene). The gate enforces the non-negotiables so you can't forget them:

| Guardrail | Fails the build if… |
|---|---|
| **branch guard** | you run the gate on `master`/`main` with uncommitted changes (work belongs on a branch) |
| **AR-1** route auth (`internal/api/route_auth_test.go`) | a new HTTP route doesn't declare its auth class |
| **AR-3** import boundaries (`internal/architecture/boundaries_test.go`) | you add a forbidden cross-layer import |
| **MT-2** complexity | a function exceeds 24 cyclomatic complexity |
| **TS-12** tests | no tests are discovered, or any fails |
| scanners | gosec / govulncheck / gitleaks find something unannotated |

Add or extend tests with the logic you change (prefer table-driven). Shared code
used by both binaries goes in `internal/`, never duplicated.

### 4. Document the change
Update `CHANGELOG.md` (Unreleased) and any affected user docs under `docs/content/`
in the same commit.

### 5. Make the gate green
`go run ./scripts/check` until it passes. This is the CI contract.

### 6. Open the pull request
Push the branch and open a PR (CI re-runs the same gate). Keep the PR scoped to the
spec. A human reviews and merges — ideally reading the diff against the spec's
acceptance criteria in a fresh pass (`review`), since the gate catches mechanical
problems but not design ones.

### 7. Reconcile after merge
Set the spec's `Status` to **Built** (see the ntlm-passthrough example), add an
evidence record in `docs/evidence/` if an ADR was involved (what was built,
tests, the command and result — see [`docs/evidence/0014-...md`](docs/evidence/0014-enforced-import-boundaries.md)),
and update `docs/maintainability.md` or `docs/metrics/` if the change created or
repaid debt.

---

## Bug-fix path

1. **Reproduce first.** Add a failing test that captures the bug where you can.
2. **Fix it**, keeping the change minimal and within the AGENTS.md rules.
3. **Changelog + check.** Update `CHANGELOG.md` (Unreleased), run
   `go run ./scripts/check`.
4. **PR** as above. An ADR is only needed if the fix changes a decision.
5. **If the same class of bug keeps recurring, make it impossible** (`sensor`):
   add a check step to `scripts/check` whose failure message tells the next person
   how to fix it. The `adrConsistency` check in `scripts/check/main.go` is the
   worked example — it exists because a mistake happened twice.

---

## The quality bar — green CI is necessary, not sufficient

The gate proves a change is *formatted, safe, within complexity limits, and that
tests pass*. It cannot tell whether the change is **focused, correct for the
actual request, and honestly tested.** That judgment is on the author — human or
model. Before opening a PR, confirm every line below; state in the PR description
what you verified and what you did **not**.

- **One change, one concern.** The diff does what the spec or issue asked and
  nothing else. No unrelated reformatting, renaming, or opportunistic "while I was
  here" edits. Found something else worth doing? Note it; open it separately.
- **Size reflects the task, not sprawl.** A large diff is fine when the work is
  large; it is not fine because unrelated files got swept in. Large, unfocused
  PRs do not get reviewed well.
- **Tests prove behavior, not coverage.** Each new test must *fail if the behavior
  regresses* — not assert a constant, not assert the mock. A bug fix includes a
  test that fails without the fix. Do not add tests whose only job is to exist.
- **Reuse before you add.** Extend the existing abstraction (`mountHostRoutes`,
  shared helpers, composables) instead of pasting a near-duplicate. If similar
  code now appears three times, extract it (AGENTS.md DRY).
- **No invented APIs or dependencies.** Every symbol is real; every new dependency
  is necessary and justified in the PR. Do not pull in a library the project can
  do without.
- **No AI tells** (AGENTS.md "AI Code Generation Hygiene"): no comments explaining
  what the standard library or an HTTP status code does, no ticket/audit-trail
  citations in code, no forcing every handler into an identical template. Code
  should read as if a careful human wrote it.
- **You read the surrounding code and matched its patterns** — this is not a
  generic solution dropped in from elsewhere.
- **Docs and `CHANGELOG.md` updated in the same change**, and you have read your
  own diff end to end as if reviewing a stranger's.

**For reviewers (and model self-review):** review against the spec's acceptance
criteria and these points, not just for a green check. A clean CI run on an
unfocused or wrongly-scoped change is still a reject.

Some of this is now **enforced**: `scripts/check` fails on audit-trail "AI tells"
in comments (issue-closing phrases, `audit item` / `checklist item` citations).
The semantic tells (pedagogical comments, uniform templates) and a PR-size budget
stay review concerns. When a low-quality pattern keeps recurring, turn it into a
check (`sensor`) rather than re-explaining it in review.

## Keeping the project honest over time

On a cadence (not per-change):
- **Measure** (`measure`) — refresh `docs/metrics/` with how the work is holding
  (first-pass check rate, reverts, rework, escaped defects, complexity trend).
- **Garden** (`garden`) — find docs/ADRs/specs that have drifted from the code and
  propose small fixes; check whether any `docs/maintainability.md` review trigger
  has come due.

## Where things live

- [`AGENTS.md`](AGENTS.md) — the rules (architecture, security, DRY, style, licensing).
- [`docs/specs/`](docs/specs/) — active and delivered specs. [`docs/adr/`](docs/adr/) — decisions (+ `README.md` index). [`docs/evidence/`](docs/evidence/) — what shipped.
- [`docs/security.md`](docs/security.md) — threat model. [`docs/maintainability.md`](docs/maintainability.md) — accepted exceptions and their review triggers.
- [`LICENSING.md`](LICENSING.md) + [`docs/commercial-licensing.md`](docs/commercial-licensing.md) — the dual-license model. [`CLA.md`](CLA.md) — contributor agreement.
