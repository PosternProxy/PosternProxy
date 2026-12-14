import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { appendFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server as HTTPServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test, type BrowserContext, type Page, type Route } from '@playwright/test'
import { apiHeaders, login } from './helpers'

type SecurityEvent = {
  id: number
  server_id: number
  server_name: string
  proxy_host_id: number | null
  proxy_host: string
  observed_at: string
  category: string
  outcome: string
  domain: string
  path: string
  client_ip: string
  reason: string
  detail: string
  count: number
}

type Target = { id: number; name: string; securityLog: string }

type Edge = Target & { stopAgent: () => Promise<void>; cleanup: () => Promise<void> }

type Harness = { agentBinary: string; securityLog: string }

const harness = async (): Promise<Harness> =>
  JSON.parse(
    await readFile(fileURLToPath(new URL('../node_modules/.tmp/posternproxy-e2e.json', import.meta.url)), 'utf8')
  ) as Harness

// One line in the shape the security sink of a server's Caddy writes for an
// access-list refusal. The node's reader turns it into a denied event.
function accessListDenial(domain: string, path: string, clientIP: string, secondsAgo: number): string {
  return (
    JSON.stringify({
      ts: Date.now() / 1000 - secondsAgo,
      logger: 'http.log.error',
      msg: 'posternproxy access_list 7',
      status: 403,
      request: { client_ip: clientIP, host: domain, uri: `${path}?session=1` },
    }) + '\n'
  )
}

async function listEvents(
  context: BrowserContext,
  headers: Record<string, string>,
  query: Record<string, string>
): Promise<SecurityEvent[]> {
  const response = await context.request.get(`/api/security-events?${new URLSearchParams(query)}`, { headers })
  if (!response.ok()) return []
  return ((await response.json()) as { events: SecurityEvent[] }).events
}

// Waits until the API has stored an event for domain, so a page failure is
// about the page and not about seeding.
async function waitForDomain(context: BrowserContext, headers: Record<string, string>, serverID: number, domain: string) {
  await expect
    .poll(async () => (await listEvents(context, headers, { server_id: String(serverID), limit: '100' })).some((e) => e.domain === domain), {
      timeout: 20_000,
    })
    .toBe(true)
}

async function localTarget(context: BrowserContext, headers: Record<string, string>): Promise<Target> {
  const response = await context.request.get('/api/servers', { headers })
  expect(response.status()).toBe(200)
  const servers = (await response.json()) as { id: number; name: string }[]
  const local = servers.find((server) => server.id === 1)
  expect(local).toBeDefined()
  return { id: 1, name: local!.name, securityLog: (await harness()).securityLog }
}

async function serverOnline(context: BrowserContext, headers: Record<string, string>, id: number): Promise<boolean> {
  const response = await context.request.get('/api/servers', { headers })
  if (!response.ok()) return false
  const servers = (await response.json()) as { id: number; online: boolean }[]
  return servers.find((server) => server.id === id)?.online ?? false
}

// Starts a real agent for a new edge server with its own security log. Its
// Caddy admin API is a stub that accepts every configuration.
async function startEdge(context: BrowserContext, headers: Record<string, string>, name: string): Promise<Edge> {
  const created = await context.request.post('/api/servers', {
    headers,
    data: { name, hostname: '127.0.0.1', deployment_type: 'manual' },
  })
  expect(created.status()).toBe(201)
  const server = (await created.json()) as { id: number; enrollment: { controller_url: string; agent_token: string } }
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
  await writeFile(securityLog, '')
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
    await context.request.delete(`/api/servers/${server.id}`, { headers })
    if (resolve(work).startsWith(resolve(tmpdir()) + sep + 'posternproxy-browser-agent-')) {
      await rm(work, { recursive: true, force: true })
    }
  }
  try {
    await expect.poll(() => serverOnline(context, headers, server.id), { timeout: 20_000 }).toBe(true)
  } catch (error) {
    await cleanup()
    throw error
  }
  return { id: server.id, name, securityLog, stopAgent, cleanup }
}

// Runs a journey once against the controller's own server and once against a
// connected edge, with the same assertions.
async function forEachServer(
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

async function openPage(page: Page) {
  await page.goto('/security-events')
  await expect(page.getByRole('heading', { name: 'Security Events' })).toBeVisible()
}

function rowFor(page: Page, text: string) {
  return page.getByRole('row').filter({ hasText: text })
}

function event(target: Target, id: number, overrides: Partial<SecurityEvent>): SecurityEvent {
  return {
    id,
    server_id: target.id,
    server_name: target.name,
    proxy_host_id: null,
    proxy_host: '',
    observed_at: new Date(Date.now() - id * 1000).toISOString(),
    category: 'access_list',
    outcome: 'denied',
    domain: `mock-${id}.security-events.e2e.test`,
    path: '/',
    client_ip: '192.0.2.10',
    reason: 'Access list',
    detail: 'access list 7',
    count: 1,
    ...overrides,
  }
}

test('admin finds Security Events beside WAF Matches in the Security navigation', async ({ page }) => {
  await login(page)
  const links = page.locator('aside').getByRole('link')
  await expect(links.filter({ hasText: 'Security Events' })).toHaveCount(1)
  const labels = (await links.allInnerTexts()).map((text) => text.trim())
  const waf = labels.indexOf('WAF Matches')
  const events = labels.indexOf('Security Events')
  expect(waf).toBeGreaterThanOrEqual(0)
  expect(Math.abs(events - waf)).toBe(1)
  await links.filter({ hasText: 'Security Events' }).click()
  await expect(page).toHaveURL(/\/security-events$/)
  await expect(page.getByRole('heading', { name: 'Security Events' })).toBeVisible()
})

test('a viewer has no Security Events entry and gets no event data', async ({ page, context, browser }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const email = 'security-events-viewer@e2e.test'
  const password = 'Disposable-viewer-password'
  const created = await context.request.post('/api/users', {
    headers,
    data: { email, name: 'Security events viewer', password, role: 'viewer' },
  })
  expect(created.status()).toBe(201)
  await context.request.post('/api/auth/login', {
    data: { email: 'nobody@security-events.e2e.test', password: 'not-a-real-password' },
    headers: { 'X-Forwarded-For': '203.0.113.77' },
  })

  const viewerContext = await browser.newContext()
  try {
    const viewer = await viewerContext.newPage()
    const apiCalls: string[] = []
    viewer.on('request', (request) => {
      if (request.url().includes('/api/security-events')) apiCalls.push(request.url())
    })
    await viewer.goto('/login')
    await viewer.getByLabel('Email').fill(email)
    await viewer.getByLabel('Password').fill(password)
    await viewer.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(viewer).toHaveURL(/\/dashboard$/)
    await expect(viewer.locator('aside').getByRole('link', { name: 'WAF Matches' })).toHaveCount(0)
    await expect(viewer.locator('aside').getByRole('link', { name: 'Security Events' })).toHaveCount(0)

    await viewer.goto('/security-events')
    await expect(viewer.getByRole('heading', { name: 'Security Events' })).toHaveCount(0)
    await expect(viewer.getByText('203.0.113.77')).toHaveCount(0)

    const viewerHeaders = await apiHeaders(viewerContext)
    const response = await viewerContext.request.get('/api/security-events', { headers: viewerHeaders })
    expect(response.status()).toBe(403)
    expect(apiCalls).toHaveLength(0)
  } finally {
    await viewerContext.close()
  }
})

test('lists real events newest first with every column, on the controller and on an edge', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'security-events-list-edge', async (target) => {
    const tag = target.id === 1 ? 'local' : 'edge'
    const older = `older-${tag}.security-events.e2e.test`
    const newer = `newer-${tag}.security-events.e2e.test`
    await appendFile(target.securityLog, accessListDenial(older, '/admin', '203.0.113.20', 120))
    await appendFile(target.securityLog, accessListDenial(newer, '/wp-login.php', '203.0.113.21', 60))
    await waitForDomain(context, headers, target.id, older)
    await waitForDomain(context, headers, target.id, newer)

    await openPage(page)
    for (const name of [/time/i, /server/i, /host|domain/i, /category/i, /outcome/i, /client/i, /path/i, /reason|detail/i]) {
      await expect(page.getByRole('columnheader', { name })).toBeVisible()
    }
    await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })

    const newerRow = rowFor(page, newer)
    const olderRow = rowFor(page, older)
    await expect(newerRow).toHaveCount(1)
    await expect(olderRow).toHaveCount(1)
    await expect(newerRow).toContainText(target.name)
    await expect(newerRow).toContainText('203.0.113.21')
    await expect(newerRow).toContainText('/wp-login.php')
    await expect(newerRow).not.toContainText('session=1')
    await expect(newerRow).toContainText(/access.?list/i)
    await expect(newerRow).toContainText(/denied/i)
    await expect(newerRow).toContainText(/\d{1,2}:\d{2}/)

    const texts = await page.getByRole('row').allInnerTexts()
    const newerAt = texts.findIndex((text) => text.includes(newer))
    const olderAt = texts.findIndex((text) => text.includes(older))
    expect(newerAt).toBeGreaterThan(0)
    expect(newerAt).toBeLessThan(olderAt)

  })
})

test('a denial is shown with an icon and text, not colour alone, on the controller and on an edge', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'security-events-denial-edge', async (target) => {
    const domain = `icon-${target.id === 1 ? 'local' : 'edge'}.security-events.e2e.test`
    await appendFile(target.securityLog, accessListDenial(domain, '/private', '198.51.100.30', 5))
    await waitForDomain(context, headers, target.id, domain)

    await openPage(page)
    await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })
    const row = rowFor(page, domain)
    await expect(row).toHaveCount(1)
    const marker = row.locator('*:has(> svg)').filter({ hasText: /^\s*denied\s*$/i })
    await expect(marker.first()).toBeVisible()
    await expect(marker.first().locator('svg').first()).toBeVisible()
  })
})

test('real sign-in failures and agent connections appear and filters narrow them', async ({ page, context, request }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const failed = await request.post('/api/auth/login', {
    data: { email: 'unknown-account@security-events.e2e.test', password: 'not-a-real-password' },
    headers: { 'X-Forwarded-For': '203.0.113.45' },
  })
  expect(failed.status()).toBe(401)
  await forEachServer(context, headers, 'security-events-filter-edge', async (target, edge) => {
    const domain = `filter-${target.id === 1 ? 'local' : 'edge'}.security-events.e2e.test`
    await appendFile(target.securityLog, accessListDenial(domain, '/filtered', '198.51.100.40', 2))
    await waitForDomain(context, headers, target.id, domain)
    const own = target.id === 1 ? { category: 'sign_in', outcome: 'failed', label: /sign.?in/i } : { category: 'agent_connection', outcome: 'connected', label: /connect/i }
    await expect
      .poll(async () => (await listEvents(context, headers, { server_id: String(target.id), category: own.category })).length)
      .toBeGreaterThan(0)

    await openPage(page)
    await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })
    await expect(rowFor(page, domain)).toHaveCount(1)
    await expect(page.getByRole('row').filter({ hasText: own.label }).first()).toBeVisible()
    if (target.id !== 1) await expect(rowFor(page, 'filter-local.security-events.e2e.test')).toHaveCount(0)
    else await expect(page.getByRole('row').filter({ hasText: edge.name })).toHaveCount(0)

    await page.getByLabel('Category', { exact: true }).selectOption(own.category)
    await expect(rowFor(page, domain)).toHaveCount(0)
    await expect(page.getByRole('row').filter({ hasText: own.label }).first()).toBeVisible()

    await page.getByLabel('Category', { exact: true }).selectOption('access_list')
    await page.getByLabel('Outcome', { exact: true }).selectOption('denied')
    await expect(rowFor(page, domain)).toHaveCount(1)
    await page.getByLabel('Outcome', { exact: true }).selectOption('succeeded')
    await expect(rowFor(page, domain)).toHaveCount(0)
    await expect(page.getByText(/no (security )?events/i)).toBeVisible()
  })
})

test('cursor paging loads older events and a filter change starts again from the first page', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'security-events-paging-edge', async (target) => {
    const requests: URL[] = []
    const first = event(target, 1, { domain: `first-page-${target.id}.security-events.e2e.test`, count: 5 })
    const second = event(target, 2, { domain: `older-page-${target.id}.security-events.e2e.test` })
    await page.route('**/api/security-events**', async (route: Route) => {
      const url = new URL(route.request().url())
      requests.push(url)
      const older = url.searchParams.get('cursor') === 'older-page'
      await route.fulfill({
        json: older ? { events: [second], next_cursor: '' } : { events: [first], next_cursor: 'older-page' },
      })
    })
    try {
      await openPage(page)
      await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })
      await expect.poll(() => requests.at(-1)?.searchParams.get('server_id')).toBe(String(target.id))
      expect(requests.at(-1)?.searchParams.get('cursor') ?? '').toBe('')
      await expect(rowFor(page, first.domain)).toHaveCount(1)
      await expect(rowFor(page, first.domain)).toContainText(/×\s*5|5 times/)

      const more = page.getByRole('button', { name: /load more|older/i })
      await more.click()
      await expect(rowFor(page, second.domain)).toHaveCount(1)
      const paged = requests.at(-1)!
      expect(paged.searchParams.get('cursor')).toBe('older-page')
      expect(paged.searchParams.get('server_id')).toBe(String(target.id))
      await expect(more).toHaveCount(0)

      await page.getByLabel('Outcome', { exact: true }).selectOption('denied')
      await expect.poll(() => requests.at(-1)?.searchParams.get('outcome')).toBe('denied')
      const restarted = requests.at(-1)!
      expect(restarted.searchParams.get('cursor') ?? '').toBe('')
      expect(restarted.searchParams.get('server_id')).toBe(String(target.id))
      await expect(rowFor(page, first.domain)).toHaveCount(1)
      await expect(rowFor(page, second.domain)).toHaveCount(0)
      await expect(page.getByRole('button', { name: /load more|older/i })).toBeVisible()
    } finally {
      await page.unroute('**/api/security-events**')
    }
  })
})

test('loading, empty and error states, on the controller and on an edge', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'security-events-states-edge', async (target) => {
    const domain = `state-${target.id === 1 ? 'local' : 'edge'}.security-events.e2e.test`
    await appendFile(target.securityLog, accessListDenial(domain, '/state', '192.0.2.50', 3))
    await waitForDomain(context, headers, target.id, domain)

    await openPage(page)
    await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })
    await expect(rowFor(page, domain)).toHaveCount(1)

    let release: () => void = () => {}
    const held = new Promise<void>((done) => { release = done })
    await page.route('**/api/security-events**', async (route) => {
      await held
      await route.fulfill({ json: { events: [], next_cursor: '' } })
    })
    await page.getByLabel('Category', { exact: true }).selectOption('certificate')
    const loading = page.getByText(/loading/i).or(page.locator('[aria-busy="true"]')).first()
    await expect(loading).toBeVisible()
    await expect(rowFor(page, domain)).toHaveCount(0)
    release()
    await expect(loading).toBeHidden()
    await expect(page.getByText(/no (security )?events/i)).toBeVisible()
    await page.unroute('**/api/security-events**')

    await page.getByLabel('Category', { exact: true }).selectOption('access_list')
    await expect(rowFor(page, domain)).toHaveCount(1)

    await page.route('**/api/security-events**', (route) =>
      route.fulfill({ status: 500, json: { error: 'failed to list security events' } })
    )
    await page.getByLabel('Outcome', { exact: true }).selectOption('denied')
    await expect(page.getByText(/(failed|unable|could not|couldn.t).*(load|list).*security events/i)).toBeVisible()
    await expect(rowFor(page, domain)).toHaveCount(0)
    await page.unroute('**/api/security-events**')
  })
})

test('an offline edge is shown as offline while its stored events stay visible; the controller never is', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const local = await localTarget(context, headers)
  const edge = await startEdge(context, headers, 'security-events-stopped-edge')
  try {
    for (const target of [local, edge]) {
      const domain = `stored-${target.id === 1 ? 'local' : 'edge'}.security-events.e2e.test`
      await appendFile(target.securityLog, accessListDenial(domain, '/stored', '198.51.100.60', 4))
      await waitForDomain(context, headers, target.id, domain)
    }
    await edge.stopAgent()
    await expect.poll(() => serverOnline(context, headers, edge.id), { timeout: 20_000 }).toBe(false)

    await openPage(page)
    await page.getByLabel('Server', { exact: true }).selectOption({ label: local.name })
    await expect(rowFor(page, 'stored-local.security-events.e2e.test')).toHaveCount(1)
    await expect(page.getByText(/offline/i)).toHaveCount(0)

    await page.getByLabel('Server', { exact: true }).selectOption({ label: edge.name })
    await expect(page.getByText(/offline/i).first()).toBeVisible()
    const stored = rowFor(page, 'stored-edge.security-events.e2e.test')
    await expect(stored).toHaveCount(1)
    await expect(stored).toContainText(edge.name)
    await expect(stored).toContainText(/\d{1,2}:\d{2}/)
  } finally {
    await edge.cleanup()
  }
})
