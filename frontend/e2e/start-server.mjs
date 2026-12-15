import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHTTPSServer } from 'node:https'
import { createServer as createHTTPServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { createInterface } from 'node:readline'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createCaddyAdmin } from './soak/caddy-admin.mjs'

const frontend = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const root = resolve(frontend, '..')
const tempRoot = resolve(tmpdir())
const data = mkdtempSync(join(tempRoot, 'posternproxy-e2e-'))
const binary = join(data, process.platform === 'win32' ? 'controller.exe' : 'controller')
const agentBinary = join(data, process.platform === 'win32' ? 'agent.exe' : 'agent')
const liveMemory = join(data, 'live-memory')
const securityLog = join(data, 'security.log')
const accessLog = join(data, 'access.log')
const metadata = join(frontend, 'node_modules', '.tmp', 'posternproxy-e2e.json')
const children = []
const expectedExits = new Set()
const servers = []
let stopping = false
let controllerCaddyAPI = 'http://127.0.0.1:1'

function stop(code = 0) {
  if (stopping) return
  stopping = true
  for (const server of servers) { server.closeAllConnections(); server.close() }
  for (const child of children) child.kill()
  // Windows may still hold the executable until its process exits.
  Promise.all(children.map((child) => new Promise((done) => {
    if (child.exitCode !== null || child.signalCode !== null || !child.pid) done()
    else child.once('close', done)
  }))).then(() => {
    if (data.startsWith(tempRoot + sep + 'posternproxy-e2e-')) {
      rmSync(data, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
    }
    rmSync(metadata, { force: true })
    process.exit(code)
  })
}

const soak = process.env.POSTERNPROXY_E2E_SOAK === '1'

// The soak must cross access-token expiry. A build overlay shortens the lifetime
// in the disposable binary, so the product needs no test-only setting.
function shortTokenOverlay() {
  const source = join(root, 'internal', 'auth', 'jwt.go')
  const original = readFileSync(source, 'utf8')
  const pattern = /AccessTokenDuration(\s+)= 15 \* time\.Minute/
  if (!pattern.test(original)) throw new Error('Access token lifetime declaration not found')
  const replacement = join(data, 'jwt.go')
  const overlay = join(data, 'overlay.json')
  writeFileSync(replacement, original.replace(pattern, 'AccessTokenDuration$1= 2 * time.Minute'))
  writeFileSync(overlay, JSON.stringify({ Replace: { [source]: replacement } }))
  return ['-overlay', overlay]
}

const build = spawnSync('go', ['build', ...(soak ? shortTokenOverlay() : []), '-o', binary, './cmd/posternproxy'], {
  cwd: root,
  stdio: ['ignore', 'ignore', 'pipe'],
})
if (build.status !== 0) {
  process.stderr.write(build.stderr ?? 'Controller build failed')
  rmSync(data, { recursive: true, force: true })
  process.exit(1)
}

const agentBuild = spawnSync('go', ['build', '-o', agentBinary, './cmd/posternproxy-agent'], {
  cwd: root, stdio: ['ignore', 'ignore', 'pipe'],
})
if (agentBuild.status !== 0) {
  process.stderr.write(agentBuild.stderr ?? 'Agent build failed')
  rmSync(data, { recursive: true, force: true })
  process.exit(1)
}
mkdirSync(dirname(metadata), { recursive: true })
writeFileSync(accessLog, '')

function launch(command, args, options) {
  const child = spawn(command, args, { stdio: 'ignore', ...options })
  children.push(child)
  child.once('error', () => stop(1))
  child.once('exit', (code) => { if (!stopping && !expectedExits.delete(child)) stop(code || 1) })
  return child
}

if (soak) {
  const { server } = createCaddyAdmin()
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  controllerCaddyAPI = `http://127.0.0.1:${server.address().port}`
}

function launchController() {
  rmSync(liveMemory, { force: true })
  const child = launch(binary, [], controllerOptions)
  if (soak) {
    // Live memory after each collection separates retained memory from the
    // collector's headroom, which dominates resident memory.
    createInterface({ input: child.stderr }).on('line', (line) => {
      const collection = /^gc \d+ .* \d+->\d+->(\d+) MB, .* (\d+) MB stacks,/.exec(line)
      if (collection) writeFileSync(liveMemory, String(Number(collection[1]) + Number(collection[2])))
    })
  }
  return child
}

const controllerOptions = {
  ...(soak ? { stdio: ['ignore', 'ignore', 'pipe'] } : {}),
  cwd: root,
  env: {
    ...process.env,
    POSTERNPROXY_DATA_DIR: data,
    POSTERNPROXY_DB_PATH: join(data, 'test.db'),
    POSTERNPROXY_CERT_DIR: join(data, 'certs'),
    POSTERNPROXY_CERT_RUNTIME_DIR: join(data, 'runtime'),
    POSTERNPROXY_LISTEN: '127.0.0.1:18181',
    POSTERNPROXY_CONTROLLER_URL: 'http://127.0.0.1:18181',
    POSTERNPROXY_CADDY_API: controllerCaddyAPI,
    // Browser tests append Caddy security-log lines here to seed the
    // controller's own server the way its Caddy would.
    POSTERNPROXY_SECURITY_LOG: securityLog,
    // Access-log lines appended here are read as the controller's own
    // server's access log, as its Caddy would write them.
    POSTERNPROXY_ACCESS_LOG: accessLog,
    POSTERNPROXY_JWT_SECRET: 'disposable-browser-test-secret-never-use-in-deployment',
    POSTERNPROXY_ADMIN_EMAIL: 'admin@e2e.test',
    POSTERNPROXY_ADMIN_PASSWORD: 'Disposable-browser-test-password',
    POSTERNPROXY_BEHIND_TLS_PROXY: 'false',
    POSTERNPROXY_TRUSTED_PROXIES: '127.0.0.1/32,::1/128',
    // The suite logs in per test and polls the API; relax the per-IP throttles
    // so sequential scenarios are not rate-limited. Production keeps the defaults.
    POSTERNPROXY_LOGIN_RATE_LIMIT: '1000',
    POSTERNPROXY_API_RATE_LIMIT: '100000',
    ...(soak ? { GODEBUG: 'gctrace=1' } : {}),
  },
}
let controller = launchController()

const details = { agentBinary, liveMemory, securityLog, accessLog }
function writeMetadata() {
  writeFileSync(metadata, JSON.stringify({ ...details, controllerPid: controller.pid }), { mode: 0o600 })
}

async function controlController(action) {
  if (action === 'stop') {
    const closed = once(controller, 'exit')
    expectedExits.add(controller)
    controller.kill()
    await closed
  } else {
    controller = launchController()
    writeMetadata()
  }
}

if (soak) {
  details.controlToken = randomBytes(24).toString('hex')
  const control = createHTTPServer((request, response) => {
    const action = request.url?.slice(1)
    if (request.method !== 'POST' || request.headers.authorization !== `Bearer ${details.controlToken}`
      || !['stop', 'start'].includes(action)) {
      response.writeHead(403).end()
      return
    }
    controlController(action).then(() => response.writeHead(204).end(), () => response.writeHead(500).end())
  })
  servers.push(control)
  control.listen(0, '127.0.0.1')
  await once(control, 'listening')
  details.controlURL = `http://127.0.0.1:${control.address().port}`
}
writeMetadata()

const secureData = join(data, 'https')
mkdirSync(secureData)
launch(binary, [], {
  cwd: root,
  env: {
    ...process.env,
    POSTERNPROXY_DATA_DIR: secureData,
    POSTERNPROXY_DB_PATH: join(secureData, 'test.db'),
    POSTERNPROXY_CERT_DIR: join(secureData, 'certs'),
    POSTERNPROXY_CERT_RUNTIME_DIR: join(secureData, 'runtime'),
    POSTERNPROXY_LISTEN: '127.0.0.1:18185',
    POSTERNPROXY_CONTROLLER_URL: 'https://cert-upload.e2e.test:18184',
    POSTERNPROXY_CADDY_API: 'http://127.0.0.1:1',
    POSTERNPROXY_JWT_SECRET: 'disposable-secure-browser-fixture',
    POSTERNPROXY_ADMIN_EMAIL: 'admin@e2e.test',
    POSTERNPROXY_ADMIN_PASSWORD: 'Disposable-browser-test-password',
    POSTERNPROXY_BEHIND_TLS_PROXY: 'true',
    POSTERNPROXY_LOGIN_RATE_LIMIT: '1000',
    POSTERNPROXY_API_RATE_LIMIT: '100000',
  },
})

const fixture = readFileSync(join(frontend, 'e2e', 'testdata', 'cert-fixture.ts'), 'utf8')
function fixturePEM(name) {
  const match = fixture.match(new RegExp('export const ' + name + ' = `([^`]+)`'))
  if (!match) throw new Error('Missing browser TLS fixture')
  return match[1]
}
const secureProxy = createHTTPSServer({ cert: fixturePEM('certPem'), key: fixturePEM('keyPem') }, (req, res) => {
  if (req.headers.host?.startsWith('attacker.test:')) {
    res.writeHead(200, { 'Content-Type': 'text/html' })
    res.end('<!doctype html><title>Cross-site browser fixture</title>')
    return
  }
  const port = req.url?.startsWith('/api/') ? 18185 : 18180
  const upstream = httpRequest({ hostname: '127.0.0.1', port, path: req.url, method: req.method,
    headers: { ...req.headers, host: `127.0.0.1:${port}`, 'x-forwarded-proto': 'https' } }, (reply) => {
    res.writeHead(reply.statusCode ?? 502, reply.headers)
    reply.pipe(res)
  })
  upstream.on('error', () => { res.writeHead(502); res.end() })
  req.on('aborted', () => upstream.destroy())
  req.pipe(upstream)
})
servers.push(secureProxy)
secureProxy.on('error', () => stop(1))
secureProxy.listen(18184, '127.0.0.1')

// Wait for the isolated controller before exposing the frontend to Playwright.
for (let attempt = 0; ; attempt++) {
  try {
    const response = await fetch('http://127.0.0.1:18181/api/version')
    if (response.ok) break
  } catch { /* The controller has not bound its port yet. */ }
  if (stopping) break
  if (attempt >= 100) { stop(1); break }
  await new Promise((done) => setTimeout(done, 100))
}
if (!stopping) {
  // Serve a production build rather than the Vite dev server. On constrained CI
  // runners, Vite's on-demand dev compilation stalls the first interaction and
  // makes the browser suite flaky; a one-time build plus `vite preview` serves
  // static assets with no compile-time jank.
  const viteEnv = { ...process.env, POSTERNPROXY_DEV_API: 'http://127.0.0.1:18181' }
  const build = spawnSync(process.execPath, ['node_modules/vite/bin/vite.js', 'build'], {
    cwd: frontend,
    stdio: ['ignore', 'ignore', 'pipe'],
    env: viteEnv,
  })
  if (build.status !== 0) {
    process.stderr.write(build.stderr ?? 'frontend build failed')
    stop(1)
  } else if (!stopping) {
    launch(process.execPath, ['node_modules/vite/bin/vite.js', 'preview', '--host', '127.0.0.1', '--port', '18180', '--strictPort'], {
      cwd: frontend,
      env: viteEnv,
    })
  }
}
process.on('SIGINT', () => stop())
process.on('SIGTERM', () => stop())
