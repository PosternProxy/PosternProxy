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

Run the fixture and capture script from the current checkout. The Access List
feeds implementation is included; a separate feature checkout is no longer needed.
The fixture uses fixed loopback ports, so only one instance may run at a time.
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

To refresh only the server list, server configuration, System Pages, host error
pages, disabled-host dialog and Parked Domains form, use:

```sh
node scripts/capture-docs.mjs --configuration-only
```

`--dead-host-only` remains available for the Parked Domains form alone. The full
capture also refreshes all of these images. Its example remote record is manually
enrolled and remains pending; the one-time enrollment dialog is closed before
any screenshots are taken. No remote agent or SSH connection is started.

Stop the fixture with Ctrl+C after capture. Start a fresh instance for each run;
the script creates an example access list and proxy host with history. Review the images before committing
and update their captions if the illustrated behavior changes. Never point the
capture script at a deployed instance or add real infrastructure identifiers.
