# Evidence: ADR 0015 — Access-list peer match and IP feeds

- **ADR:** [../adr/0015-access-list-peer-match.md](../adr/0015-access-list-peer-match.md)
- **Spec:** [../specs/access-list-ip-feeds.md](../specs/access-list-ip-feeds.md)

## 2026-11-30: implementation on feature/access-list-ip-feeds

- **Status of the ADR:** still Proposed. This entry records what the tests
  exercised. It is not an acceptance.
- **Scope:** match mode `client`/`peer`, provider-preset and https URL feeds,
  preview-before-save, per-feed replacement, the 10,000-range bound, and the
  SSRF refusal for custom URLs. Trusted-proxy behavior is unchanged aside from
  the move of its fetcher into `internal/iplist`.
- **Commands and results:**
  - `go run ./scripts/check` exited 0 ("All checks passed in 49s"). Go tests:
    273 total, 269 passed, 0 failed, 4 skipped. Frontend type-check, lint,
    production build, and `npm audit` passed. gosec, govulncheck (no
    vulnerabilities), and gitleaks (no leaks) passed.
  - `npm run test:e2e` from `frontend/` — 27 passed, including the new
    access-list scenarios and the existing browser suite.
- **Exercised:** `peer` emits `remote_ip` and `client` (including an empty mode)
  emits `client_ip`. A blank match mode on update keeps `peer`. A bare address
  is stored as a host prefix. `0.0.0.0/0`, an invalid CIDR, a non-https URL, a
  loopback URL, a private URL, and a link-local URL are refused. A Cloudflare
  snapshot previews without persisting, then a save replaces only that feed and
  leaves the manual rule. A feed over 10,000 ranges is refused with the count
  in the error. Audit rows record create, create_feed, update_feed, and
  delete_feed. The browser test saves a peer-mode Cloudflare snapshot (the
  editor requires an explicit acknowledgement first) and refuses `http://`
  before anything is staged. When Caddy does not apply a committed write, the
  API returns the saved list and the editor still attaches the feed.
- **Learned:** with no Caddy admin API, every save returns 502 after the row
  commits. Stopping there drops a feed that was only staged in the dialog. The
  full browser suite also crosses the default 120 request/minute API limit;
  the suite sets `POSTERNPROXY_API_RATE_LIMIT`. Production stays at 120 unless
  that variable is set.
- **Not tested or built:** no background refresh. The live Caddy subtest — a
  peer allow of the loopback peer succeeds despite a non-local forwarded
  header, and a peer allow of a documentation CDN range does not — needs
  `POSTERNPROXY_TEST_CADDY` and the `integration` build tag. It was not run, so
  this record does not validate ADR 0015. Trusted-proxy behavior was not
  re-specified; its fetcher moved to `internal/iplist` and the existing
  trusted-proxy tests passed.
