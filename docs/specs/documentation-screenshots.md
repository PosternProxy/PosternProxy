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
