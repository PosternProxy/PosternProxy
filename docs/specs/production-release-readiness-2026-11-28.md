# Production release readiness, November 28

## Owner evidence and scope decisions

- Auto HTTPS fix confirmed working by Michael after the dev deployment.
- NTLM authentication and exercised failure/recovery cases confirmed working by
  Michael: wrong password, cancelled login and page reloads request proper
  credentials; no user leakage reported in those cases. Detailed evidence and
  its limits are in `../evidence/0013-ntlm-passthrough.md`.
- Michael explicitly skipped populated beta upgrade and recovery qualification
  for this first production release, prioritizing upgrade guarantees after
  production exists. Historical beta in-place upgrade/populated rollback support
  is therefore outside this release's qualified scope. This decision does not
  establish that those paths pass or remove existing automated recovery tests.
- Michael said sustained-operation testing is harder at this stage. It is still
  unverified; he has not explicitly waived it or accepted a resource-leak risk.
  The suggested 24-hour duration was a recommendation, not a previously agreed
  minimum or an automated gate.

## Existing evidence

The earlier Auto HTTPS development worktree passed the full project check and all 24 browser cases,
including encrypted recovery, TLS mode handling and agent application readiness.
Hugo passed and the Auto HTTPS source review found no actionable defects. The
dev deployment verified build identity, embedded assets, service health and
preservation of data/configuration/credentials/firewall. Those are historical
results for that worktree, not automatic evidence for later source changes.

The synthetic-control-plane worktree at `b07bbd8` plus uncommitted harness and
server-picker changes passed the full check and all 18 current ordinary browser
tests. Its three-minute synthetic smoke passed six cycles and the resource
budgets. The earlier Auto HTTPS source/test changes were removed by an external
workspace operation during this task and were not restored; reconcile the final
candidate's contents before qualification. These checks do not qualify release
packages or establish a full-duration sustained pass.

## Remaining release evidence

Automated coverage added since this note, and what it leaves open, is recorded in
`beta-exit-synthetic-qualification.md` under Evidence.

- Concurrent distinct-user NTLM isolation from the same public IP, unless the
  owner confirms it was included in his reported tests.
- Owner-run multi-server interruption/reconnection and restart observation on
  representative configured agents; existing automated reconciliation coverage
  remains valid but does not establish this manual observation.
- Exact final-candidate native Windows, Linux amd64/arm64 and Docker packaging,
  install/reinstall/restart qualification through the release workflow. The last
  beta passed its workflow; the changed candidate needs its own evidence.
- A synthetic control-plane harness is now available with resource budgets and
  a passing three-minute smoke (six UI lifecycle cycles, rejection/retry and
  agent reconnects). Its default 30-minute run remains unexecuted. See
  `control-plane-sustained-operation.md`; the smoke does not close sustained
  qualification, and no risk acceptance is inferred.

The first production release must state its supported install/upgrade scope and
NTLM limitations. No stable publication or final production approval is recorded
by this note.
