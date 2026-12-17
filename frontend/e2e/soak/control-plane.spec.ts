import { writeFile } from 'node:fs/promises'
import { performance } from 'node:perf_hooks'
import { expect, test, type BrowserContext, type CDPSession, type Page } from '@playwright/test'
import { ADMIN, apiHeaders, login } from '../helpers'
import { observerJSON, observerRefreshes } from './observer'
import { absoluteBudgets, budgetViolations, resourceGrowth, slopeBudgets, type Sample } from './resources'
import { controllerResources, createTarget, restartController } from './target'
import { openTail } from './access-log'

type Target = Awaited<ReturnType<typeof createTarget>>
type Headers = Record<string, string>
type Host = { id: number; domain_names: string[]; forward_port: number; enabled: boolean; server_id: number; access_log_enabled: boolean }
type State = { server_id: number; status: string; desired_revision: number; applied_revision: number }
const agentCount = 4
const accessTokenSeconds = 120

const seconds = Number(process.env.POSTERNPROXY_SOAK_SECONDS ?? '1800')
if (!Number.isInteger(seconds) || seconds < 180 || seconds > 86_400) {
  throw new Error('POSTERNPROXY_SOAK_SECONDS must be an integer from 180 to 86400')
}

async function hostFor(context: BrowserContext, headers: Headers, domain: string) {
  const hosts = await observerJSON<Host[]>(context, headers, 'GET', '/api/proxy-hosts')
  return hosts.find((host) => host.domain_names.includes(domain))
}

async function stateFor(context: BrowserContext, headers: Headers, serverID: number) {
  const states = await observerJSON<State[]>(context, headers, 'GET', '/api/configuration')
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

// Playwright keeps every expected value until the test ends, so a multi-hour
// soak compares whole configurations itself and hands expect only the result.
function keptAccepted(target: Target, previous: string) {
  expect(JSON.stringify(target.acceptedConfig()) === previous,
    `${target.serverName} kept its last accepted configuration`).toBe(true)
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
  await page.getByLabel('Keep an access log for this host').check()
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
  keptAccepted(target, previous)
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
  keptAccepted(target, previous)
  await target.startAgent()
  await converged(context, headers, target)
  receivedHost(target, domain, 8083)
}

// Three is coprime to agentCount, so every agent takes the failure path in turn.
function exercisesFailure(index: number) { return index % 3 === 0 }

async function selectServer(page: Page, from: string, to: string) {
  if (from !== to) {
    await page.locator('aside').getByRole('button', { name: from, exact: true }).click()
    await page.getByRole('button', { name: to, exact: true }).click()
  }
  await page.getByRole('link', { name: 'Proxy Hosts', exact: true }).click()
}

async function reconnected(context: BrowserContext, headers: Headers, target: Target, port: number) {
  await converged(context, headers, target)
  receivedHost(target, target.standingDomain, port)
}

async function churn(context: BrowserContext, headers: Headers, target: Target, kind: number, index: number) {
  if (kind === 0) await target.stopAgent()
  else if (kind === 1) await target.stopAgent('SIGKILL')
  else {
    for (let flap = 0; flap < 3; flap++) {
      await target.stopAgent('SIGKILL')
      await target.startAgent()
      await new Promise((resolve) => setTimeout(resolve, 300))
    }
    await target.stopAgent('SIGKILL')
  }
  const port = 8100 + index % 100
  const previous = JSON.stringify(target.acceptedConfig())
  await target.setStanding(port)
  keptAccepted(target, previous)
  await target.startAgent()
  await reconnected(context, headers, target, port)
}

function assertNoBleed(targets: Target[]) {
  for (const target of targets) {
    expect(target.receivedDomains()).toContain(target.standingDomain)
    expect(target.receivedDomains().filter((domain) => !domain.endsWith(`.${target.serverName}.soak.test`)),
      `${target.serverName} received another agent's host`).toEqual([])
  }
}

// One agent is offline with an unsent edit when the controller goes down; the
// others must reconnect by themselves with the credentials they already hold.
async function controllerOutage(page: Page, context: BrowserContext, headers: Headers, targets: Target[]) {
  const [offline, ...others] = targets as [Target, ...Target[]]
  await offline.stopAgent()
  await offline.setStanding(8300)
  await restartController(6000)
  await Promise.all(others.map(async (target, index) => {
    await target.setStanding(8301 + index)
    await reconnected(context, headers, target, 8301 + index)
  }))
  await offline.startAgent()
  await reconnected(context, headers, offline, 8300)
  await expect(page).toHaveURL(/\/proxy-hosts/)
  await expect(page.getByRole('button', { name: 'Add Proxy Host' })).toBeVisible()
}

async function cycle(page: Page, context: BrowserContext, headers: Headers, target: Target, index: number) {
  const domain = `cycle${index}.${target.serverName}.soak.test`
  await create(page, domain)
  expect(await hostFor(context, headers, domain)).toMatchObject({ server_id: target.serverID, enabled: true, forward_port: 8080, access_log_enabled: true })
  await converged(context, headers, target)
  receivedHost(target, domain, 8080)
  await edit(page, domain, 8081)
  expect(await hostFor(context, headers, domain)).toMatchObject({ forward_port: 8081, access_log_enabled: true })
  await converged(context, headers, target)
  receivedHost(target, domain, 8081)
  if (exercisesFailure(index)) {
    await failedApply(page, context, headers, target, domain)
    await offlineEdit(page, context, headers, target, domain)
  }
  const row = hostRow(page, domain)
  await row.getByRole('button', { name: 'Enabled', exact: true }).click()
  await page.getByRole('button', { name: 'Disable Host', exact: true }).click()
  await expect(row.getByRole('button', { name: 'Disabled', exact: true })).toBeVisible()
  expect((await hostFor(context, headers, domain))?.enabled).toBe(false)
  await converged(context, headers, target)
  receivedHost(target, domain)
  await row.getByRole('button', { name: 'Disabled', exact: true }).click()
  await expect(row.getByRole('button', { name: 'Enabled', exact: true })).toBeVisible()
  expect((await hostFor(context, headers, domain))?.enabled).toBe(true)
  await converged(context, headers, target)
  receivedHost(target, domain, exercisesFailure(index) ? 8083 : 8081)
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

test('sustained UI configuration lifecycle converges without resource growth', async ({ page, context, browser }, testInfo) => {
  test.setTimeout((seconds + 360) * 1000)
  const started = performance.now()
  const samples: Sample[] = []
  const browserErrors: string[] = []
  const httpFailures: { status: number; path: string }[] = []
  const transportFailures: string[] = []
  const unresolvedAuthentication = new Set<string>()
  let completed = 0
  let passed = false
  let failure: 'assertion_or_setup' | 'cleanup' | null = 'assertion_or_setup'
  const targets: Target[] = []
  let outage: { startedSeconds: number; finishedSeconds: number; expectedFailures: number } | undefined
  let inOutage = false
  let expiryRefreshes = 0
  let observer: BrowserContext | undefined
  let tail: Awaited<ReturnType<typeof openTail>> | undefined
  let refreshes = 0
  let authenticationChallenges = 0
  let monitorAuthentication = false
  let monitorTransport = false
  const headers: Headers = {}
  const writeSummary = (finished: boolean) => writeFile(testInfo.outputPath('soak-summary.json'), JSON.stringify({
    finished, passed, failure, requestedSeconds: seconds, elapsedSeconds: (performance.now() - started) / 1000,
    completedCycles: completed, agents: agentCount, outage, accessTokenSeconds, refreshes, expiryRefreshes,
    observerRefreshes: observer ? observerRefreshes(observer) : 0,
    authenticationChallenges, unresolvedAuthentication: [...unresolvedAuthentication],
    browserErrors, httpFailures, transportFailures, absoluteBudgets, slopeBudgets,
    accessLog: { tail: tail?.stats, linesWritten: targets.map((target) => target.accessLines()) },
    growth: resourceGrowth(samples), samples,
  }, null, 2))
  page.on('pageerror', () => browserErrors.push('uncaught browser exception'))
  page.on('requestfailed', (request) => {
    const path = new URL(request.url()).pathname
    if (!monitorTransport || !path.startsWith('/api/')) return
    if (inOutage) outage!.expectedFailures++
    else transportFailures.push(`${request.method()} ${path}`)
  })
  page.on('response', (response) => {
    const path = new URL(response.url()).pathname
    if (!path.startsWith('/api/')) return
    if (path === '/api/auth/refresh' && response.ok()) {
      refreshes++
      if (monitorTransport) expiryRefreshes++
    }
    const key = `${response.request().method()} ${path}`
    if (monitorAuthentication && response.status() === 401) {
      authenticationChallenges++
      unresolvedAuthentication.add(key)
    }
    if (response.ok()) unresolvedAuthentication.delete(key)
    if (response.status() >= 400 && response.status() !== 401) {
      if (inOutage) outage!.expectedFailures++
      else httpFailures.push({ status: response.status(), path })
    }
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
    for (let index = 1; index <= agentCount; index++) {
      const target = await createTarget(observer, headers, `agent${index}`)
      targets.push(target)
      await reconnected(observer, headers, target, 8100)
    }
    // Live tail stays open on the first agent for the whole run, alongside
    // every configuration change and churn below (AC 17).
    tail = await openTail(browser, String(testInfo.project.use.baseURL), targets[0]!.serverID, () => inOutage)
    await tail.keep()
    await page.reload()
    await page.getByRole('link', { name: 'Proxy Hosts', exact: true }).click()
    monitorTransport = true
    const servers = await observerJSON<{ name: string; is_local: boolean }[]>(observer, headers, 'GET', '/api/servers')
    const local = servers.find((server) => server.is_local)
    expect(local).toBeDefined()
    let selected = local!.name
    let restartCycle = 0
    const cdp = await context.newCDPSession(page)
    while (performance.now() - started < seconds * 1000 || completed < 8) {
      const cycleStarted = performance.now()
      const index = completed + 1
      const active = targets[index % targets.length]!
      await selectServer(page, selected, active.serverName)
      selected = active.serverName
      const session = observer
      const idle = targets.filter((entry) => entry !== active)
      await Promise.all([
        cycle(page, session, headers, active, index),
        ...idle.map((entry, position) => churn(session, headers, entry, (index + position) % 3, index)),
      ])
      completed++
      assertNoBleed(targets)
      if (!outage && performance.now() - started >= seconds * 1000 / 3) {
        outage = { startedSeconds: (performance.now() - started) / 1000, finishedSeconds: 0, expectedFailures: 0 }
        inOutage = true
        await controllerOutage(page, session, headers, targets)
        // The page polls every five seconds; let a failed poll settle first.
        await new Promise((resolve) => setTimeout(resolve, 6000))
        inOutage = false
        outage.finishedSeconds = (performance.now() - started) / 1000
        restartCycle = completed
        assertNoBleed(targets)
      }
      expect(browserErrors).toEqual([])
      expect(httpFailures).toEqual([])
      expect(transportFailures).toEqual([])
      expect(tail.stats.browserErrors).toBe(0)
      expect(tail.stats.httpFailures).toEqual([])
      expect(tail.stats.transportFailures).toBe(0)
      await tail.keep()
      await new Promise((resolve) => setTimeout(resolve, Math.max(0, 30_000 - (performance.now() - cycleStarted))))
      if (completed >= 3 && (!restartCycle || completed >= restartCycle + 3)) samples.push(await sample(cdp, completed, started))
      console.info(`Soak cycle ${completed} settled after ${Math.round((performance.now() - started) / 1000)} seconds`)
      // A checkpoint keeps the evidence if the run dies before the finally block.
      if (completed % 20 === 0) await writeSummary(false)
    }
    expect(outage?.finishedSeconds, 'the run included a controller restart').toBeGreaterThan(0)
    expect(samples.length).toBeGreaterThanOrEqual(3)
    expect(tail.stats.states.ok ?? 0, 'live tail answered').toBeGreaterThan(0)
    expect(tail.stats.freshRows, 'live tail showed new rows').toBeGreaterThan(0)
    expect(budgetViolations(resourceGrowth(samples))).toEqual([])
    const elapsed = (performance.now() - started) / 1000
    if (elapsed > 2 * accessTokenSeconds) expect(expiryRefreshes, 'the page refreshed an expired token').toBeGreaterThan(0)
    expect(authenticationChallenges).toBeGreaterThanOrEqual(expiryRefreshes)
    expect(browserErrors).toEqual([])
    expect(httpFailures).toEqual([])
    expect(transportFailures).toEqual([])
    await expect.poll(() => [...unresolvedAuthentication], { timeout: 15_000 }).toEqual([])
    passed = true
    failure = null
  } finally {
    let cleanupError: unknown
    // Close the tail first: it would otherwise poll a server being deleted.
    try { await tail?.close() }
    catch (error) { cleanupError ??= error }
    for (const target of targets) {
      try { await target.close() }
      catch (error) { cleanupError ??= error }
    }
    try { await observer?.close() }
    catch (error) { cleanupError ??= error }
    if (cleanupError) { passed = false; failure = 'cleanup' }
    await writeSummary(true)
    if (cleanupError) throw cleanupError
  }
})
