# Security events and access logs: combined review

- **Date:** 2026-12-15.
- **Scope:** slices 1 and 2 on `feature/security-events-and-access-logs`,
  starting at `afbffbd`; slice 3 remains out of scope.
- **Context:** resumed by an agent that did not implement I1–I8. This is a
  combined implementation review, not owner acceptance of ADR 0020.

## Findings and changes

1. **Upstream 403 attribution (AC 2).** The owner requested the missing
   Upstream label. The generated proxy chain appends a constant marker
   only after access-list and rate-limit checks reach the upstream handler.
   The shared reader and wire validator retain only the fixed Upstream value
   on a 403. The page shows it beside the status. Existing unmarked records
   remain unmarked; their provenance cannot be inferred from status alone.
2. **Sanitization before disk (AC 23).** Access paths were redacted only when
   read, and the security sink wrote raw request headers and query strings.
   Both generated sinks now filter request data before writing it. Caddy
   removes queries and fragments and replaces every path segment of at least
   20 characters, including long word slugs. The reader still applies its
   token patterns to older records. Security logs replace raw certificate
   error text with a fixed reason and strip issuer queries. Existing files
   are not rewritten by this change.
3. **Refusal events with access logging on (AC 1–3).** The real combined
   configuration writes refusals under `http.log.error.posternproxy` when
   access logging is enabled. The security parser accepted only the unnamed
   logger, silently losing those events. It now accepts both exact names.
   The generated-Caddy test enables both sinks and proves the two refusal
   events survive while the upstream's own 403 is not a refusal event.

## Verification

- Regression tests cover fixed reason validation, both refusal logger names,
  upstream versus access-list 403 attribution, raw-file sanitization and
  consecutive secret path segments. The browser journey checks the label on
  the controller and a real outbound agent edge.
- The full pinned-Caddy integration suite passes against a freshly built
  artifact verified with the repository's patched toolchain and module pins.
- Full gate and browser results are recorded in the slice 2 plan and ADR
  evidence.
- I8's 1800-second soak remains evidence for `aa56bfc`, before these review
  fixes. The soak uses a simulated Caddy and does not prove encoder behavior;
  the integration suite exercises the real generated encoders. No new
  8-hour soak or deployment was performed.

## Boundaries retained

Admin-only routes remain declared in the route registry; no new endpoint or
mutating log action was added. Host ownership checks and server-correlated
replies stay in the service and hub. Access logs remain on their source
server, and edges use their existing outbound connection. Retention and
masking continue through configuration revisions. Licensing is unchanged.

ADR 0020 was subsequently accepted by the owner on 2026-12-15, including the
recommended slice 1 choices. Slice 3 remains separate from I9 implementation
closure. See [release readiness](security-events-release-readiness.md) for
the follow-up transport, privacy and HTTPS fixes and their verification.
The final browser rerun reproduced the pre-existing HTTPS refresh flake:
66 passed, one failed; HTTPS then passed 3/3 in isolation. The earlier full
run passed 67/67. The final full rerun is not represented as green.
