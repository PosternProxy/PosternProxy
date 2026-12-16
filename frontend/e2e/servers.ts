import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server as HTTPServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test, type BrowserContext } from '@playwright/test'

// A server a journey runs against, with the log files its Caddy would write.
// Browser tests append lines to these files to seed that server.
export type Target = { id: number; name: string; securityLog: string; accessLog: string }

export type Edge = Target & { stopAgent: () => Promise<void>; cleanup: () => Promise<void> }

type Harness = { agentBinary: string; securityLog: string; accessLog: string }

export const harness = async (): Promise<Harness> =>
  JSON.parse(
    await readFile(
      fileURLToPath(new URL('../node_modules/.tmp/posternproxy-e2e.json', import.meta.url)),
      'utf8'
    )
  ) as Harness

export async function localTarget(
  context: BrowserContext,
  headers: Record<string, string>
): Promise<Target> {
  const response = await context.request.get('/api/servers', { headers })
  expect(response.status()).toBe(200)
  const servers = (await response.json()) as { id: number; name: string }[]
  const local = servers.find((server) => server.id === 1)
  expect(local).toBeDefined()
  const { securityLog, accessLog } = await harness()
  return { id: 1, name: local!.name, securityLog, accessLog }
}

export async function serverOnline(
  context: BrowserContext,
  headers: Record<string, string>,
  id: number
): Promise<boolean> {
  const response = await context.request.get('/api/servers', { headers })
  if (!response.ok()) return false
  const servers = (await response.json()) as { id: number; online: boolean }[]
  return servers.find((server) => server.id === id)?.online ?? false
}

// Starts a real agent for a new edge server with its own security and access
// logs. Its Caddy admin API is a stub that accepts every configuration.
export async function startEdge(
  context: BrowserContext,
  headers: Record<string, string>,
  name: string
): Promise<Edge> {
  const created = await context.request.post('/api/servers', {
    headers,
    data: { name, hostname: '127.0.0.1', deployment_type: 'manual' },
  })
  expect(created.status()).toBe(201)
  const server = (await created.json()) as {
    id: number
    enrollment: { controller_url: string; agent_token: string }
  }
  const caddy: HTTPServer = createServer((request, response) => {
    request.resume()
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end('{}')
  })
  caddy.listen(0, '127.0.0.1')
  await once(caddy, 'listening')
  const address = caddy.address()
  if (!address || typeof address === 'string') throw new Error('Missing stub Caddy port')
  const work = await mkdtemp(join(tmpdir(), 'posternproxy-browser-agent-'))
  const securityLog = join(work, 'security.log')
  const accessLog = join(work, 'access.log')
  await writeFile(securityLog, '')
  await writeFile(accessLog, '')
  const agent = spawn((await harness()).agentBinary, [], {
    stdio: 'ignore',
    env: {
      ...process.env,
      POSTERNPROXY_CONTROLLER_URL: server.enrollment.controller_url,
      POSTERNPROXY_AGENT_TOKEN: server.enrollment.agent_token,
      POSTERNPROXY_SERVER_ID: String(server.id),
      POSTERNPROXY_CADDY_API: `http://127.0.0.1:${address.port}`,
      POSTERNPROXY_CERT_RUNTIME_DIR: join(work, 'runtime'),
      POSTERNPROXY_CERT_DIR: join(work, 'legacy'),
      POSTERNPROXY_SECURITY_LOG: securityLog,
      POSTERNPROXY_ACCESS_LOG: accessLog,
      POSTERNPROXY_WAF_LOG: join(work, 'waf.log'),
    },
  })
  const exited = once(agent, 'close')
  let agentStopped = false
  const stopAgent = async () => {
    if (agentStopped) return
    agentStopped = true
    agent.kill()
    await exited
  }
  const cleanup = async () => {
    await stopAgent()
    caddy.closeAllConnections()
    await new Promise<void>((done) => caddy.close(() => done()))
    // Hosts keep a server from being deleted; remove the edge's own first so
    // no offline edge is left behind for later specs.
    for (const kind of ['proxy-hosts', 'redirection-hosts', 'dead-hosts', 'stream-hosts']) {
      const listed = await context.request.get(`/api/${kind}?server_id=${server.id}`, { headers })
      if (!listed.ok()) continue
      for (const host of (await listed.json()) as { id: number; server_id: number }[]) {
        if (host.server_id === server.id) {
          await context.request.delete(`/api/${kind}/${host.id}`, { headers })
        }
      }
    }
    const removed = await context.request.delete(`/api/servers/${server.id}`, { headers })
    expect(removed.ok(), `delete edge server ${server.id}`).toBe(true)
    if (resolve(work).startsWith(resolve(tmpdir()) + sep + 'posternproxy-browser-agent-')) {
      await rm(work, { recursive: true, force: true })
    }
  }
  try {
    await expect
      .poll(() => serverOnline(context, headers, server.id), { timeout: 20_000 })
      .toBe(true)
  } catch (error) {
    await cleanup()
    throw error
  }
  return { id: server.id, name, securityLog, accessLog, stopAgent, cleanup }
}

// Runs a journey once against the controller's own server and once against a
// connected edge, with the same assertions.
export async function forEachServer(
  context: BrowserContext,
  headers: Record<string, string>,
  edgeName: string,
  journey: (target: Target, edge: Edge) => Promise<void>
) {
  const local = await localTarget(context, headers)
  const edge = await startEdge(context, headers, edgeName)
  try {
    await test.step(`controller's own server (${local.name})`, () => journey(local, edge))
    await test.step(`edge server (${edge.name})`, () => journey(edge, edge))
  } finally {
    await edge.cleanup()
  }
}
