# PosternProxy Frontend

Vue 3 + TypeScript + Vite SPA for the PosternProxy controller. Built output
(`dist/`) is embedded into the Go controller binary via `go:embed` and served
at the controller's root path — there is no standalone deployment.

## Stack

- **Vue 3** (Composition API, `<script setup>`)
- **TypeScript** (strict)
- **Vite** dev server / build
- **Pinia** for auth and server-context state
- **vue-router** for routing
- **Tailwind CSS** for styling
- **Axios** for the API client (`src/api/`)
- **ESLint** (flat config) + **Prettier**

## Project layout

```
src/
  api/          API clients — one per resource, plus createResourceClient factory
  assets/       Static assets bundled by Vite
  components/   Shared components (DeleteConfirmDialog, ServerPicker, etc.)
  composables/  Reusable composition functions (useResourceList, etc.)
  router/       vue-router config
  stores/       Pinia stores (auth, servers, server context)
  types/        Shared TS types mirroring backend models
  utils/        Shared helpers (errors, formatting)
  views/        Route-level views — one folder per major resource
```

## Prerequisites

- Node `^20.19.0 || >=22.12.0`
- A running controller backend on `http://localhost:81` (`go run ./cmd/posternproxy`)
- For the HTTP development UI, set `POSTERNPROXY_BEHIND_TLS_PROXY=false` on the
  backend and allow `http://localhost:3000` with `POSTERNPROXY_ALLOWED_ORIGINS`

## Development

```sh
npm install
npm run dev          # Vite dev server with HMR, proxies /api and /ws → :81
```

Vite serves on `http://localhost:3000`. The dev server proxies `/api/*`
and `/ws/*` to the Go controller — start the controller first
(`go run ./cmd/posternproxy` from the repo root).
Set `POSTERNPROXY_DEV_API` when starting Vite to override the backend target.

## Build

```sh
npm run build        # type-check + production build → dist/
npm run build-only   # production build without type-check
npm run preview      # serve dist/ for local verification
```

The controller embeds `internal/ui/dist/`, not `frontend/dist/` directly. The
production scripts copy the output into that directory before compiling Go.
Use `bash scripts/build.sh` from the repository root, or `scripts/build.ps1` on
Windows, to build the embedded UI, controller, agent, Caddy, and checksums
together. A bare `go build` embeds whatever files are already in `internal/ui/dist/`.

## Lint and format

```sh
npm run lint           # ESLint with --fix
npm run lint:check     # ESLint without modifying files (CI)
npm run format         # Prettier write
npm run format:check   # Optional Prettier check
npm run type-check     # vue-tsc, no emit
```

## Browser acceptance

Run `npx playwright install chromium` once, then `npm run test:e2e`. The harness
builds isolated controller/agent binaries and uses temporary databases. Ports
18180, 18181, 18184 and 18185 must be free. No existing service is reused.
The HTTPS project uses a disposable self-signed fixture with Chromium hostname
mapping, so the system hosts file and trust store are unchanged. Tests cover
encrypted recovery, applied agent readiness and HTTPS cookies/CSRF in addition
to normal management workflows. `npm run type-check` also checks the test files.

## Sustained control-plane test

Run `npm run test:soak` for a 30-minute observation in a disposable installation.
It drives the UI through repeated host changes using the real controller and
outbound agent. A deterministic Caddy admin fixture records accepted configuration
and injects rejection; it does not proxy traffic. Real-Caddy translation/traffic
coverage remains in the Go integration suite.

For a three-minute harness smoke run in PowerShell:

```powershell
$env:POSTERNPROXY_SOAK_SECONDS = '180'
npm run test:soak
Remove-Item Env:POSTERNPROXY_SOAK_SECONDS
```

In Bash, use `POSTERNPROXY_SOAK_SECONDS=180 npm run test:soak`. Durations must be
integer seconds between 180 and 86400. Cycles are paced to respect the unchanged
management rate limit. Do not run this alongside the ordinary browser suite;
both use the disposable harness ports listed above. Linux and Windows resource
sampling is supported; an unavailable measurement fails the run.

The test keeps a browser page alive and drives four outbound agents, each with its
own server row, domains and fixture. Each cycle edits a host on one agent through
the UI while the other three are stopped, killed or made to flap; every agent must
converge within 15 seconds of reconnecting, and no agent may receive another's
host. One third of the way through, the controller is taken down and restarted
while one agent is offline with an unsent edit. The disposable controller is built
with a two-minute access-token lifetime, so the page must refresh its session
repeatedly. On Windows every agent stop is a forced termination.

The test samples controller RSS, live memory (Go heap and stacks left after the
latest collection) and handles/file descriptors, garbage-collected browser JS heap
and DOM counts after warmup. Settled growth budgets are controller RSS +64 MiB,
live memory +32 MiB, handles/FDs +64, browser heap +32 MiB and DOM nodes +2000.
With at least 20 samples, a least-squares slope must also stay below 128 KiB live
memory, 0.5 handles, 32 KiB browser heap and 5 DOM nodes per cycle. RSS has the
same 128 KiB limit but needs 60 samples, about an hour's run, because it keeps
rising for roughly the first half hour after a restart before levelling off, and
collector headroom moves it by megabytes between samples. Shorter runs report slopes without
enforcing them, so memory leaked outside the Go heap shows up only against the
absolute RSS budget until then. Controller figures cover the process started by the restart.
These budgets detect bounded regressions; they are not a capacity benchmark or
proof that no slow leak exists. History and audit storage growth from mutations is
intentional.

The result is written to `soak-results/**/soak-summary.json`, including failures
and resource samples without credentials or full configuration. A smoke pass
validates the harness; record a completed 30-minute run separately before citing
sustained qualification.

## Recommended IDE setup

VS Code + the official [Vue (Volar)](https://marketplace.visualstudio.com/items?itemName=Vue.volar)
extension. Disable Vetur if present.
