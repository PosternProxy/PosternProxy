import { appendFile, writeFile } from 'node:fs/promises'
import { expect, type Browser, type Page } from '@playwright/test'
import { login } from '../helpers'

// Lines per agent per second. Heavier than a busy small site, so the agent's
// log reads compete with configuration while the soak runs (AC 17).
const linesPerTick = 10
const tickMilliseconds = 250

function accessLine(host: string, sequence: number): string {
  return JSON.stringify({
    level: 'info',
    ts: Date.now() / 1000,
    logger: 'http.log.access.posternproxy',
    msg: 'handled request',
    request: { client_ip: '203.0.113.10', method: 'GET', host, uri: `/soak/${sequence}?q=1` },
    duration: 0.0012,
    size: 512,
    status: 200,
  }) + '\n'
}

// Appends access lines for host to path for as long as it runs, the way the
// node's Caddy would; it keeps writing while the agent is down.
export async function startAccessWriter(path: string, host: string) {
  await writeFile(path, '')
  let sequence = 0
  let writing = Promise.resolve()
  const timer = setInterval(() => {
    const lines: string[] = []
    for (let i = 0; i < linesPerTick; i++) lines.push(accessLine(host, ++sequence))
    writing = writing.then(() => appendFile(path, lines.join(''))).catch(() => undefined)
  }, tickMilliseconds)
  return {
    lines: () => sequence,
    stop: async () => {
      clearInterval(timer)
      await writing
    },
  }
}

export type TailStats = {
  serverID: number
  polls: number
  states: Record<string, number>
  freshRows: number
  newestSequence: number
  restarts: number
  httpFailures: { status: number; path: string }[]
  transportFailures: number
  browserErrors: number
}

// Keeps the access-log page open on one server with live tail on, in its own
// session so its token refreshes cannot race the main page's. Agent churn and
// the 10-minute limit switch the tail off; keep() switches it back on.
export async function openTail(browser: Browser, baseURL: string, serverID: number, inOutage: () => boolean) {
  const context = await browser.newContext({ baseURL, extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.31' } })
  const page: Page = await context.newPage()
  const stats: TailStats = {
    serverID, polls: 0, states: {}, freshRows: 0, newestSequence: 0, restarts: 0,
    httpFailures: [], transportFailures: 0, browserErrors: 0,
  }
  page.on('pageerror', () => stats.browserErrors++)
  page.on('requestfailed', (request) => {
    if (new URL(request.url()).pathname.startsWith('/api/') && !inOutage()) stats.transportFailures++
  })
  page.on('response', async (response) => {
    const path = new URL(response.url()).pathname
    if (!path.startsWith('/api/')) return
    if (response.status() >= 400 && response.status() !== 401 && !inOutage()) {
      stats.httpFailures.push({ status: response.status(), path })
    }
    if (!path.endsWith('/access-logs') || !response.ok()) return
    const body = await response.json().catch(() => null) as { state: string; rows: { path: string }[] | null } | null
    if (!body) return
    stats.polls++
    stats.states[body.state] = (stats.states[body.state] ?? 0) + 1
    for (const row of body.rows ?? []) {
      const sequence = Number(/^\/soak\/(\d+)$/.exec(row.path)?.[1] ?? 0)
      if (sequence > stats.newestSequence) {
        stats.newestSequence = sequence
        stats.freshRows++
      }
    }
  })
  await login(page)
  const open = () => page.goto(`/access-logs?server=${serverID}`)
  await open()
  const tail = page.getByRole('button', { name: 'Live tail', exact: true })

  async function keep() {
    if (await tail.getAttribute('aria-pressed') === 'true') return
    if (await tail.isDisabled()) await open()
    await expect(page.getByRole('heading', { name: 'Access Logs' })).toBeVisible()
    if (await tail.isEnabled() && await tail.getAttribute('aria-pressed') !== 'true') {
      await tail.click()
      stats.restarts++
    }
  }

  return { stats, keep, close: () => context.close() }
}
