# Interventions log (MS-1)

One line each time a person had to correct the agent, or the agent corrected a
mistake of its own that a check could have caught. Group by cause when reviewing:
the largest group is the next `sensor` or `AGENTS.md` change. This log measures
where the harness is weak — it is not a performance record and never counts lines.

| Date | What the agent did | What was corrected | Rule or check that now prevents it |
|---|---|---|---|
| 2026-11-28 | Opened a separate branch for each small adoption edit | Batch adoption edits onto one long-lived branch; ship when reviewable | none — convention only (recorded in the agent workflow notes) |
| 2026-11-28 | Created an ADR as `0010`, colliding with the existing `0010-portable-backup-format.md` | Renumbered to `0014`; index and references updated | none — candidate sensor: fail the build on duplicate/non-sequential ADR numbers |

## Known test-reliability issues (MS-1)

| Date | Area | Symptom | Status |
|---|---|---|---|
| 2026-11-28 | `frontend/e2e/hosts.spec.ts` | Flaky 403 from a CSRF double-submit race: concurrent safe requests seed divergent `csrf_token` values (seed-if-absent), so the captured header can mismatch the jar cookie | Open — passes on re-run; harness-level, not a product defect. Candidate fix: have `apiHeaders` settle the SPA or seed CSRF deterministically before login |
