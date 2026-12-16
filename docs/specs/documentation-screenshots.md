# Documentation screenshot refresh

- **Status:** Built
- **Scope:** Documentation assets and the repeatable local capture script.

Replace the older Access List image with the editor containing match modes and
capture its provider-feed controls. Add Trusted Proxies and missing illustrations
from the proxy-host guides, quick start, forwarding, redirects, users, API tokens
and server setup. Use actual UI controls with reserved example domains/addresses
in a disposable local fixture. Capture the access-list feeds feature branch
while it remains separate from the documentation branch.

Do not connect to infrastructure, provision remote machines or publish tokens.
Unsaved forms must be identified as examples in captions. Live provisioning
screenshots require a separate representative isolated agent run.

Verify every captured image visually, embed it in the relevant guide, build Hugo
and run `go run ./scripts/check`.

## Outcome

Captured and visually reviewed 22 images from the isolated access-list feeds
build, plus the current Parked Domains form from the documentation checkout,
then embedded all 23 images in the relevant guides with descriptive alt
text and example-data captions. Access Lists now shows match modes plus a
separate Cloudflare feed preview; Trusted Proxies shows an unsaved snapshot.
The capture script uses actual UI interactions, creates sample configuration
history and captures token setup without generating a token. Refresh instructions
record the temporary feature-branch requirement.
The `--dead-host-only` capture mode refreshes the parked-domain example without
replacing images of feed controls from the separate feature build.

All screenshot references resolve. The Hugo production build and full
`go run ./scripts/check` gate passed. Browser checks verified image loading and
no horizontal overflow for Access Lists, Trusted Proxies and quick start at
1440px and 390px. The remaining live-provisioning screenshot placeholder is
intentionally retained; no remote machine was provisioned.

## Server configuration and system-page refresh (2026-12-15)

Refresh the screenshot set against the current branch so navigation and edited
forms match the UI. Add server configuration, System Pages and disabled-host
503 examples. Update server action instructions, the server column reference,
error-page precedence and backup documentation. Capture only the disposable
fixture with reserved examples; close one-time enrollment material before any
capture. The remote example remains manually enrolled and offline, with no
remote provisioning or network connection. Extend the existing capture script
with a focused `--configuration-only` mode and inspect all changed images.

Delivered: all 26 screenshot assets were captured from the current disposable
fixture and visually reviewed, including three new images for server
configuration, System Pages and the disabled-host dialog. Updated the multi-server,
HTTP/2, certificate, settings, parked-domain, backup and error-page guides, added
a dedicated System Pages guide, and corrected screenshot refresh instructions.
The capture helper closes enrollment credentials before capture and the focused
parked-domain mode now uses the documented 503 example.

Validation:

- Full capture succeeded; the extracted parked-domain helper was also exercised
  through `--dead-host-only`.
- `hugo --gc --minify` passed (existing hint-shortcode deprecation warning).
- All 28 screenshot references resolve to the 26 expected assets.
- Chromium checks passed for six rendered guides at 1440px and 390px: all images
  decoded, no horizontal overflow, no page errors. New System Pages and
  multi-server mobile layouts were visually reviewed.
- Frontend lint and both capture scripts' Node syntax checks passed.
- `go run ./scripts/check` passed Go analysis, security/vulnerability checks and
  379 tests with five environment-dependent skips; the existing historical
  gitleaks finding still prevents a green full gate. See
  [disabled-host-503.md](disabled-host-503.md) for its recorded location.
- No real infrastructure was contacted, no SSH provisioning was started, and no
  enrollment credential or private key was captured.
