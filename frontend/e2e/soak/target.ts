import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { expect, type BrowserContext } from '@playwright/test'
import { observerRequest } from './observer'
import { createCaddyAdmin } from './caddy-admin.mjs'

const metadataPath = fileURLToPath(new URL('../../node_modules/.tmp/posternproxy-e2e.json', import.meta.url))
const run = promisify(execFile)

async function metadata(): Promise<{ agentBinary: string; controllerPid: number }> {
  const value = JSON.parse(await readFile(metadataPath, 'utf8')) as { agentBinary: string; controllerPid: number }
  if (!value.agentBinary || !Number.isSafeInteger(value.controllerPid) || value.controllerPid < 1) {
    throw new Error('Missing disposable controller/agent metadata')
  }
  return value
}

export async function controllerResources(): Promise<{ rssBytes: number; handles: number }> {
  const { controllerPid } = await metadata()
  let result: { rssBytes: number; handles: number }
  if (process.platform === 'linux') {
    const status = await readFile(`/proc/${controllerPid}/status`, 'utf8')
    const resident = /^VmRSS:\s+(\d+) kB$/m.exec(status)
    if (!resident) throw new Error('Controller RSS measurement is unavailable')
    result = { rssBytes: Number(resident[1]) * 1024, handles: (await readdir(`/proc/${controllerPid}/fd`)).length }
  } else if (process.platform === 'win32') {
    const command = `$p = Get-Process -Id ${controllerPid} -ErrorAction Stop; @{rssBytes=$p.WorkingSet64; handles=$p.HandleCount} | ConvertTo-Json -Compress`
    const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], {
      windowsHide: true, timeout: 10_000,
    })
    result = JSON.parse(stdout) as typeof result
  } else {
    throw new Error('Controller resource sampling requires Linux or Windows')
  }
  if (!Number.isFinite(result.rssBytes) || result.rssBytes <= 0 || !Number.isInteger(result.handles) || result.handles < 1) {
    throw new Error('Invalid controller resource measurement')
  }
  return result
}

export async function createTarget(context: BrowserContext, headers: Record<string, string>) {
  const { agentBinary } = await metadata()
  const work = await mkdtemp(join(tmpdir(), 'posternproxy-soak-agent-'))
  let agent: ChildProcess | undefined
  let agentClosed: Promise<void> | undefined
  let serverID: number | undefined
  let enrollment: { controller_url: string; agent_token: string } | undefined

  const fixture = createCaddyAdmin()
  const admin = fixture.server

  async function stopAgent() {
    if (!agent) return
    const child = agent
    const closed = agentClosed
    agent = undefined
    agentClosed = undefined
    if (child.exitCode === null && child.signalCode === null) child.kill()
    const kill = setTimeout(() => child.kill('SIGKILL'), 5000)
    try { await closed } finally { clearTimeout(kill) }
  }

  async function close() {
    await stopAgent()
    try {
      admin.closeAllConnections()
      if (admin.listening) {
        await new Promise<void>((done, fail) => admin.close((err) => err ? fail(err) : done()))
      }
      if (serverID !== undefined) {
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
      },
    })
    const child = agent
    agentClosed = new Promise<void>((done) => child.once('close', () => done()))
    await once(child, 'spawn')
  }

  try {
    admin.listen(0, '127.0.0.1')
    await once(admin, 'listening')
    const created = await context.request.post('/api/servers', {
      headers, data: { name: 'soak-agent', hostname: '127.0.0.1', deployment_type: 'manual' },
    })
    try {
      expect(created.status()).toBe(201)
      const record = await created.json() as { id: number; enrollment: typeof enrollment }
      serverID = record.id
      enrollment = record.enrollment
    } finally { await created.dispose() }
    await startAgent()
    return { serverID: serverID!, serverName: 'soak-agent', acceptedConfig: fixture.acceptedConfig,
      rejectNext: fixture.rejectNext, stopAgent, startAgent, close }
  } catch (error) {
    await close()
    throw error
  }
}
