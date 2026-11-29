import { writeFile } from 'node:fs/promises'
import { performance } from 'node:perf_hooks'
import { expect, test, type BrowserContext, type CDPSession, type Page } from '@playwright/test'
import { ADMIN, apiHeaders, login } from '../helpers'
import { observerRequest } from './observer'
import { controllerResources, createTarget } from './target'

type Target = Awaited<ReturnType<typeof createTarget>>
type Headers = Record<string, string>
type Host = { id: number; domain_names: string[]; forward_port: number; enabled: boolean; server_id: number }
type State = { server_id: number; status: string; desired_revision: number; applied_revision: number }
type Sample = { cycle: number; seconds: number; rssBytes: number; handles: number; heapBytes: number; domNodes: number }
const observerRefreshes = new WeakMap<BrowserContext, number>()

const seconds = Number(process.env.POSTERNPROXY_SOAK_SECONDS ?? '1800')
if (!Number.isInteger(seconds) || seconds < 180 || seconds > 86_400) {
  throw new Error('POSTERNPROXY_SOAK_SECONDS must be an integer from 180 to 86400')
}

async function getJSON<T>(context: BrowserContext, headers: Headers, path: string): Promise<T> {
  const previousAuthorization = headers.Authorization
  const response = await observerRequest(context, headers, 'GET', path)
  if (headers.Authorization !== previousAuthorization) {
    observerRefreshes.set(context, (observerRefreshes.get(context) ?? 0) + 1)
  }
  try {
    expect(response.status(), `GET ${path}`).toBe(200)
    return await response.json() as T
  } finally { await response.dispose() }
}

async function hostFor(context: BrowserContext, headers: Headers, domain: string) {
  const hosts = await getJSON<Host[]>(context, headers, '/api/proxy-hosts')
  return hosts.find((host) => host.domain_names.includes(domain))
}

async function stateFor(context: BrowserContext, headers: Headers, serverID: number) {
  const states = await getJSON<State[]>(context, headers, '/api/configuration')
  const state = states.find((entry) => entry.server_id === serverID)
  expect(state, 'target server configuration state exists').toBeDefined()
  return state!
}

async function converged(context: BrowserContext, headers: Headers, target: Target) {
  await expect.poll(async () => {
    const state = await stateFor(context, headers, target.serverID)
    return state.status === 'applied' && state.desired_revision === state.applied_revision
  }, { timeout: 15_000, intervals: [500, 1000] }).toBe(true)
}

function receivedHost(target: Target, domain: string, port?: number) {
  const config = JSON.stringify(target.acceptedConfig())
  if (port === undefined) expect(config).not.toContain(domain)
  else {
    expect(config).toContain(domain)
    expect(config).toContain(`127.0.0.1:${port}`)
  }
}

function hostRow(page: Page, domain: string) {
  return page.getByRole('row').filter({ hasText: domain })
}

async function save(page: Page, name: 'Create' | 'Save Changes') {
  await page.getByRole('button', { name, exact: true }).click()
  await expect(page.getByRole('heading', { name: /^(Add|Edit) Proxy Host$/ })).toHaveCount(0)
}

async function edit(page: Page, domain: string, port: number) {
  await hostRow(page, domain).getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByPlaceholder('80').fill(String(port))
  await save(page, 'Save Changes')
}

async function create(page: Page, domain: string) {
  await page.getByRole('button', { name: 'Add Proxy Host' }).click()
  const input = page.getByPlaceholder('example.com')
  await input.fill(domain)
  await input.press('Enter')
  await page.getByPlaceholder('192.168.1.10').fill('127.0.0.1')
  await page.getByPlaceholder('80').fill('8080')
  await page.getByRole('button', { name: /^HTTP Only/ }).click()
  await save(page, 'Create')
  await expect(hostRow(page, domain)).toBeVisible()
}

async function failedApply(page: Page, context: BrowserContext, headers: Headers, target: Target, domain: string) {
  const previous = JSON.stringify(target.acceptedConfig())
  target.rejectNext()
  await edit(page, domain, 8082)
  await expect.poll(async () => (await stateFor(context, headers, target.serverID)).status,
    { timeout: 15_000, intervals: [500, 1000] }).toBe('failed')
  const failed = await stateFor(context, headers, target.serverID)
  expect(failed.applied_revision).toBeLessThan(failed.desired_revision)
  expect((await hostFor(context, headers, domain))?.forward_port).toBe(8082)
  expect(JSON.stringify(target.acceptedConfig())).toBe(previous)
  const status = page.getByRole('region', { name: 'Configuration status' })
    .locator('p.font-medium').filter({ hasText: new RegExp(`^Server ${target.serverID}:`) })
  await expect(status).toHaveText(`Server ${target.serverID}: configuration failed`, { timeout: 15_000 })
  await status.locator('../..').getByRole('button', { name: 'Retry sync' }).click()
  await converged(context, headers, target)
  receivedHost(target, domain, 8082)
}

async function offlineEdit(page: Page, context: BrowserContext, headers: Headers, target: Target, domain: string) {
  await target.stopAgent()
  const previous = JSON.stringify(target.acceptedConfig())
  await edit(page, domain, 8083)
  const waiting = await stateFor(context, headers, target.serverID)
  expect(waiting.applied_revision).toBeLessThan(waiting.desired_revision)
  expect((await hostFor(context, headers, domain))?.forward_port).toBe(8083)
  expect(JSON.stringify(target.acceptedConfig())).toBe(previous)
  await target.startAgent()
  await converged(context, headers, target)
  receivedHost(target, domain, 8083)
}

async function cycle(page: Page, context: BrowserContext, headers: Headers, target: Target, index: number) {
  const domain = `soak-${index}.e2e.test`
  await create(page, domain)
  expect(await hostFor(context, headers, domain)).toMatchObject({ server_id: target.serverID, enabled: true, forward_port: 8080 })
  await converged(context, headers, target)
  receivedHost(target, domain, 8080)
  await edit(page, domain, 8081)
  expect((await hostFor(context, headers, domain))?.forward_port).toBe(8081)
  await converged(context, headers, target)
  receivedHost(target, domain, 8081)
  if (index % 3 === 0) {
    await failedApply(page, context, headers, target, domain)
    await offlineEdit(page, context, headers, target, domain)
  }
  const row = hostRow(page, domain)
  await row.getByRole('button', { name: 'Enabled', exact: true }).click()
  await expect(row.getByRole('button', { name: 'Disabled', exact: true })).toBeVisible()
  expect((await hostFor(context, headers, domain))?.enabled).toBe(false)
  await converged(context, headers, target)
  receivedHost(target, domain)
  await row.getByRole('button', { name: 'Disabled', exact: true }).click()
  await expect(row.getByRole('button', { name: 'Enabled', exact: true })).toBeVisible()
  expect((await hostFor(context, headers, domain))?.enabled).toBe(true)
  await converged(context, headers, target)
  receivedHost(target, domain, index % 3 === 0 ? 8083 : 8081)
  await row.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('heading', { name: 'Delete Proxy Host', exact: true }).locator('..')
    .getByRole('button', { name: 'Delete', exact: true }).click()
  await expect(row).toHaveCount(0)
  expect(await hostFor(context, headers, domain)).toBeUndefined()
  await converged(context, headers, target)
  receivedHost(target, domain)
  await page.getByRole('link', { name: 'Dashboard', exact: true }).click()
  await page.getByRole('link', { name: 'Proxy Hosts', exact: true }).click()
}

async function sample(cdp: CDPSession, index: number, started: number): Promise<Sample> {
  await cdp.send('HeapProfiler.collectGarbage')
  const heap = await cdp.send('Runtime.getHeapUsage')
  const dom = await cdp.send('Memory.getDOMCounters')
  return { cycle: index, seconds: (performance.now() - started) / 1000,
    ...await controllerResources(), heapBytes: heap.usedSize, domNodes: dom.nodes }
}

function median(samples: Sample[], key: keyof Sample) {
  const values = samples.map((entry) => entry[key]).sort((a, b) => a - b)
  return values[Math.floor(values.length / 2)]!
}

function resourceBudgets(samples: Sample[]) {
  const baseline = samples.slice(0, 1)
  const settled = samples.slice(-3)
  const budgets = { rssBytes: 64 * 1024 * 1024, handles: 64, heapBytes: 32 * 1024 * 1024, domNodes: 2000 }
  for (const key of Object.keys(budgets) as (keyof typeof budgets)[]) {
    expect(median(settled, key) - median(baseline, key), `settled ${key} growth`).toBeLessThanOrEqual(budgets[key])
  }
}

test('sustained UI configuration lifecycle converges without resource growth', async ({ page, context, browser }, testInfo) => {
  test.setTimeout((seconds + 180) * 1000)
  const started = performance.now()
  const samples: Sample[] = []
  const browserErrors: string[] = []
  const httpFailures: { status: number; path: string }[] = []
  const transportFailures: string[] = []
  const unresolvedAuthentication = new Set<string>()
  let completed = 0
  let passed = false
  let failure: 'assertion_or_setup' | 'cleanup' | null = 'assertion_or_setup'
  let target: Target | undefined
  let observer: BrowserContext | undefined
  let refreshes = 0
  let authenticationChallenges = 0
  let monitorAuthentication = false
  let monitorTransport = false
  const headers: Headers = {}
  page.on('pageerror', () => browserErrors.push('uncaught browser exception'))
  page.on('requestfailed', (request) => {
    const path = new URL(request.url()).pathname
    if (monitorTransport && path.startsWith('/api/')) transportFailures.push(`${request.method()} ${path}`)
  })
  page.on('response', (response) => {
    const path = new URL(response.url()).pathname
    if (!path.startsWith('/api/')) return
    if (path === '/api/auth/refresh' && response.ok()) refreshes++
    const key = `${response.request().method()} ${path}`
    if (monitorAuthentication && response.status() === 401) {
      authenticationChallenges++
      unresolvedAuthentication.add(key)
    }
    if (response.ok()) unresolvedAuthentication.delete(key)
    if (response.status() >= 400 && response.status() !== 401) httpFailures.push({ status: response.status(), path })
  })
  try {
    await login(page)
    monitorAuthentication = true
    observer = await browser.newContext({
      baseURL: testInfo.project.use.baseURL,
      extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.30' },
    })
    const authenticated = await observer.request.post('/api/auth/login', { data: ADMIN })
    try { expect(authenticated.status()).toBe(201) }
    finally { await authenticated.dispose() }
    Object.assign(headers, await apiHeaders(observer))
    target = await createTarget(observer, headers)
    await converged(observer, headers, target)
    await page.reload()
    await page.getByRole('link', { name: 'Proxy Hosts', exact: true }).click()
    monitorTransport = true
    const servers = await getJSON<{ name: string; is_local: boolean }[]>(observer, headers, '/api/servers')
    const local = servers.find((server) => server.is_local)
    expect(local).toBeDefined()
    await page.locator('aside').getByRole('button', { name: local!.name, exact: true }).click()
    await page.getByRole('button', { name: target.serverName, exact: true }).click()
    await page.getByRole('link', { name: 'Proxy Hosts', exact: true }).click()
    const cdp = await context.newCDPSession(page)
    while (performance.now() - started < seconds * 1000 || completed < 6) {
      const cycleStarted = performance.now()
      await cycle(page, observer, headers, target, completed + 1)
      completed++
      expect(browserErrors).toEqual([])
      expect(httpFailures).toEqual([])
      expect(transportFailures).toEqual([])
      await new Promise((resolve) => setTimeout(resolve, Math.max(0, 30_000 - (performance.now() - cycleStarted))))
      if (completed >= 3) samples.push(await sample(cdp, completed, started))
      console.info(`Soak cycle ${completed} settled after ${Math.round((performance.now() - started) / 1000)} seconds`)
    }
    expect(samples.length).toBeGreaterThanOrEqual(4)
    resourceBudgets(samples)
    expect(browserErrors).toEqual([])
    expect(httpFailures).toEqual([])
    expect(transportFailures).toEqual([])
    await expect.poll(() => [...unresolvedAuthentication], { timeout: 15_000 }).toEqual([])
    passed = true
    failure = null
  } finally {
    let cleanupError: unknown
    try { await target?.close() }
    catch (error) { cleanupError = error }
    try { await observer?.close() }
    catch (error) { cleanupError ??= error }
    if (cleanupError) { passed = false; failure = 'cleanup' }
    await writeFile(testInfo.outputPath('soak-summary.json'), JSON.stringify({
      passed, failure, requestedSeconds: seconds, elapsedSeconds: (performance.now() - started) / 1000,
      completedCycles: completed, refreshes, observerRefreshes: observer ? observerRefreshes.get(observer) ?? 0 : 0,
      authenticationChallenges, unresolvedAuthentication: [...unresolvedAuthentication],
      browserErrors, httpFailures, transportFailures, samples,
    }, null, 2))
    if (cleanupError) throw cleanupError
  }
})
