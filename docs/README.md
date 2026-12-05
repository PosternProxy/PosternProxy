# PosternProxy Documentation Site

The documentation site is built with [Hugo](https://gohugo.io/) and the
[Hugo Book](https://github.com/alex-shpak/hugo-book) theme.

## Requirements

- Hugo Extended 0.158.0 or newer
- Go 1.25 or newer
- Git

## Local development

On Windows, install a compatible Extended build from an Administrator
PowerShell session:

```powershell
choco uninstall hugo hugo-extended -y
choco install hugo-extended --version=0.163.0 -y
hugo version
```

Do not install the `hugo` and `hugo-extended` Chocolatey packages together;
they both provide `hugo.exe`, and the older package can win on `PATH`.

Run these commands from this directory:

```sh
hugo server -D --disableFastRender --renderToMemory
```

Hugo downloads the pinned theme module on the first run and serves the site at
`http://localhost:1313/`.

Use one preview instance. Rendering in memory keeps the preview separate from
production builds in `public/`; full rendering keeps all pages current when
shared templates change. Restart an existing preview after adding theme partial
overrides so every page picks up the same layout.

To create a production build:

```sh
hugo --gc --minify
```

The generated site is written to `public/` and is not committed.

## Refreshing UI screenshots

Screenshots in `static/images/screenshots/` come from the actual Vue frontend
and an isolated browser-test controller, using documentation-reserved values.
The Caddy admin fixture accepts configuration but does not proxy live traffic.
Forms show unsaved examples unless their captions explicitly describe saved
records. No real credentials, generated tokens or private keys are captured.
The capture includes Access List match modes and feed controls, Trusted Proxies,
proxy-host tabs, redirects, forwarding, users, token setup, certificates and
server setup. Configuration history comes from actual example host edits.

The capture script requires the access-list feeds implementation. Until that
feature is merged, run the disposable fixture from an isolated checkout of
`feature/access-list-ip-feeds` and run the capture script from this documentation
checkout. Both use the same fixed loopback ports; only one fixture may run.
The documented production and preview Hugo commands continue to run from `docs/`.

From `frontend/`, install the locked dependencies with `npm ci` and Chromium
with `npx playwright install chromium`. Start a fresh disposable instance:

```powershell
$env:POSTERNPROXY_E2E_SOAK = '1'
node e2e/start-server.mjs
```

Then, in another terminal from `frontend/`, run:

```sh
node scripts/capture-docs.mjs
```

To refresh only the Parked Domains form from the current documentation checkout,
start its disposable fixture and run `node scripts/capture-docs.mjs --dead-host-only`.
This capture includes the current HTTP-only, certificate and access-list controls
and does not require the access-list feeds branch.

Stop the fixture with Ctrl+C after capture. Start a fresh instance for each run;
the script creates an example access list and proxy host with history. Review the images before committing
and update their captions if the illustrated behavior changes. Never point the
capture script at a deployed instance or add real infrastructure identifiers.
