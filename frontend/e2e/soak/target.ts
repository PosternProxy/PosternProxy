import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { expect, type BrowserContext } from '@playwright/test'
import { observerJSON, observerRequest } from './observer'
import { createCaddyAdmin } from './caddy-admin.mjs'
import { startAccessWriter } from './access-log'

const handleScript = fileURLToPath(new URL('./process-handles.ps1', import.meta.url))
const metadataPath = fileURLToPath(new URL('../../node_modules/.tmp/posternproxy-e2e.json', import.meta.url))
const run = promisify(execFile)

type Metadata = { agentBinary: string; controllerPid: number; controlURL: string; controlToken: string; liveMemory: string }

async function metadata(): Promise<Metadata> {
  const value = JSON.parse(await readFile(metadataPath, 'utf8')) as Metadata
  if (!value.agentBinary || !Number.isSafeInteger(value.controllerPid) || value.controllerPid < 1) {
    throw new Error('Missing disposable controller/agent metadata')
  }
  return value
}

async function controlController(action: 'stop' | 'start') {
  const { controlURL, controlToken } = await metadata()
  const response = await fetch(`${controlURL}/${action}`, {
    method: 'POST', headers: { Authorization: `Bearer ${controlToken}` },
  })
  if (response.status !== 204) throw new Error(`Controller ${action} failed`)
}

// Holds the controller down long enough for the agents to notice, then waits
// until it serves requests again.
export async function restartController(downMilliseconds: number) {
  const { controllerPid: previous } = await metadata()
  await controlController('stop')
  await new Promise((done) => setTimeout(done, downMilliseconds))
  await controlController('start')
  expect((await metadata()).controllerPid).not.toBe(previous)
  await expect.poll(async () => {
    try { return (await fetch('http://127.0.0.1:18181/api/version')).ok } catch { return false }
  }, { timeout: 15_000, intervals: [100] }).toBe(true)
}

type ProcessResources = { rssBytes: number; handles: number; threadHandles: number; handleTypes?: Record<string, number> }

export async function controllerResources(): Promise<ProcessResources & { controllerPid: number; liveBytes: number }> {
  const { controllerPid, liveMemory } = await metadata()
  let result: ProcessResources
  if (process.platform === 'linux') {
    const status = await readFile(`/proc/${controllerPid}/status`, 'utf8')
    const resident = /^VmRSS:\s+(\d+) kB$/m.exec(status)
    if (!resident) throw new Error('Controller RSS measurement is unavailable')
    result = { rssBytes: Number(resident[1]) * 1024, handles: (await readdir(`/proc/${controllerPid}/fd`)).length, threadHandles: 0 }
  } else if (process.platform === 'win32') {
    const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', handleScript, '-ProcessId', String(controllerPid)], { windowsHide: true, timeout: 20_000 })
    result = JSON.parse(stdout) as ProcessResources
    // A Go process always has threads, so none means the types were not read.
    if (!Number.isInteger(result.threadHandles) || result.threadHandles < 1) throw new Error('Invalid controller thread measurement')
  } else {
    throw new Error('Controller resource sampling requires Linux or Windows')
  }
  if (!Number.isFinite(result.rssBytes) || result.rssBytes <= 0 || !Number.isInteger(result.handles) || result.handles < 1) {
    throw new Error('Invalid controller resource measurement')
  }
  let liveMB = 0
  await expect.poll(async () => {
    liveMB = Number(await readFile(liveMemory, 'utf8').catch(() => ''))
    return liveMB
  }, { message: 'controller reported its live memory', timeout: 10_000 }).toBeGreaterThan(0)
  return { controllerPid, ...result, liveBytes: liveMB * 1024 * 1024 }
}

export async function createTarget(context: BrowserContext, headers: Record<string, string>, name: string) {
  const standingDomain = `standing.${name}.soak.test`
  let standingID: number | undefined

  const { agentBinary } = await metadata()
  const work = await mkdtemp(join(tmpdir(), 'posternproxy-soak-agent-'))
  let agent: ChildProcess | undefined
  let agentClosed: Promise<void> | undefined
  let serverID: number | undefined
  let enrollment: { controller_url: string; agent_token: string } | undefined

  const fixture = createCaddyAdmin()
  const admin = fixture.server
  const accessLog = join(work, 'access.log')
  let writer: Awaited<ReturnType<typeof startAccessWriter>> | undefined

  async function stopAgent(signal: NodeJS.Signals = 'SIGTERM') {
    if (!agent) return
    const child = agent
    const closed = agentClosed
    agent = undefined
    agentClosed = undefined
    if (child.exitCode === null && child.signalCode === null) child.kill(signal)
    const kill = setTimeout(() => child.kill('SIGKILL'), 5000)
    try { await closed } finally { clearTimeout(kill) }
  }

  async function close() {
    await stopAgent()
    await writer?.stop()
    try {
      admin.closeAllConnections()
      if (admin.listening) {
        await new Promise<void>((done, fail) => admin.close((err) => err ? fail(err) : done()))
      }
      if (serverID !== undefined) {
        const hosts = await observerJSON<{ id: number; server_id: number }[]>(context, headers, 'GET', '/api/proxy-hosts')
        for (const host of hosts.filter((entry) => entry.server_id === serverID)) {
          await (await observerRequest(context, headers, 'DELETE', `/api/proxy-hosts/${host.id}`)).dispose()
        }
        const response = await observerRequest(context, headers, 'DELETE', `/api/servers/${serverID}`)
        try { expect(response.status()).toBe(204) } finally { await response.dispose() }
      }
    } finally {
      if (!resolve(work).startsWith(resolve(tmpdir()) + sep + 'posternproxy-soak-agent-')) {
        throw new Error('Unexpected disposable agent directory')
      }
      await rm(work, { recursive: true, force: true })
    }
  }

  // The standing host stays configured for the whole run, so every reconnect has
  // a saved edit to apply and a domain no other agent may receive.
  async function setStanding(port: number) {
    const host = { server_id: serverID, domain_names: [standingDomain], forward_scheme: 'http',
      forward_host: '127.0.0.1', forward_port: port, http_only: true, access_log_enabled: true }
    const saved = standingID === undefined
      ? await observerJSON<{ id: number }>(context, headers, 'POST', '/api/proxy-hosts', host)
      : await observerJSON<{ id: number }>(context, headers, 'PUT', `/api/proxy-hosts/${standingID}`, host)
    standingID = saved.id
  }

  async function startAgent() {
    if (agent) throw new Error('Synthetic agent is already running')
    const address = admin.address()
    if (!address || typeof address === 'string' || !enrollment || serverID === undefined) {
      throw new Error('Synthetic agent target is not initialized')
    }
    agent = spawn(agentBinary, [], {
      stdio: 'ignore', windowsHide: true,
      env: {
        ...process.env,
        POSTERNPROXY_CONTROLLER_URL: enrollment.controller_url,
        POSTERNPROXY_AGENT_TOKEN: enrollment.agent_token,
        POSTERNPROXY_SERVER_ID: String(serverID),
        POSTERNPROXY_CADDY_API: `http://127.0.0.1:${address.port}`,
        POSTERNPROXY_CERT_RUNTIME_DIR: join(work, 'runtime'),
        POSTERNPROXY_CERT_DIR: join(work, 'legacy'),
        POSTERNPROXY_ACCESS_LOG: accessLog,
      },
    })
    const child = agent
    agentClosed = new Promise<void>((done) => child.once('close', () => done()))
    await once(child, 'spawn')
  }

  try {
    admin.listen(0, '127.0.0.1')
    await once(admin, 'listening')
    const record = await observerJSON<{ id: number; enrollment: typeof enrollment }>(context, headers, 'POST',
      '/api/servers', { name, hostname: '127.0.0.1', deployment_type: 'manual' })
    serverID = record.id
    enrollment = record.enrollment
    await setStanding(8100)
    writer = await startAccessWriter(accessLog, standingDomain)
    await startAgent()
    return { serverID: serverID!, serverName: name, standingDomain, acceptedConfig: fixture.acceptedConfig,
      rejectNext: fixture.rejectNext, receivedDomains: fixture.receivedDomains, setStanding, stopAgent, startAgent, close,
      accessLines: () => writer?.lines() ?? 0 }
  } catch (error) {
    await close()
    throw error
  }
}
