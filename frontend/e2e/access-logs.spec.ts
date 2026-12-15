import { expect, test, type Page } from '@playwright/test'
import {
  accessLine,
  appendLines,
  chooseServer,
  createHost,
  hostKinds,
  hostPaths,
  openAccessLogs,
  rowFor,
  rowTexts,
  texts,
  waitForRows,
} from './access-log-fixtures'
import { apiHeaders, login } from './helpers'
import { forEachServer, localTarget } from './servers'

// Each journey runs on two servers and starts a real agent.
test.describe.configure({ timeout: 180_000 })

const columns = ['Time', 'Host', 'Method', 'Path', 'Status', 'Duration', 'Bytes', 'Client']

function tag(serverID: number) {
  return serverID === 1 ? 'local' : 'edge'
}

function trackLogRequests(page: Page): string[] {
  const seen: string[] = []
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (pathname.startsWith('/api/') && pathname.endsWith('/access-logs')) seen.push(request.url())
  })
  return seen
}

test('admin finds Access Logs beside Security Events in the Security navigation', async ({
  page,
}) => {
  await login(page)
  const links = page.locator('aside').getByRole('link')
  await expect(links.filter({ hasText: 'Access Logs' })).toHaveCount(1)
  const labels = (await links.allInnerTexts()).map((text) => text.trim())
  const events = labels.indexOf('Security Events')
  const logs = labels.indexOf('Access Logs')
  expect(events).toBeGreaterThanOrEqual(0)
  expect(Math.abs(logs - events)).toBe(1)
  await links.filter({ hasText: 'Access Logs' }).click()
  await expect(page).toHaveURL(/\/access-logs$/)
  await expect(page.getByRole('heading', { name: 'Access Logs' })).toBeVisible()
  // With no parameter the page shows the controller's own server.
  await expect(page.getByLabel('Server', { exact: true })).toHaveValue('1')
})

test('a viewer has no Access Logs entry or Access log links and gets no rows', async ({
  page,
  context,
  browser,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'viewer-hidden.access-logs.e2e.test'
  const host = await createHost(context, headers, 'proxy', 1, domain)
  const { accessLog } = await localTarget(context, headers)
  await appendLines(accessLog, [accessLine(domain, '/viewer-secret', { clientIP: '203.0.113.91' })])
  await waitForRows(context, headers, 1, domain)

  const email = 'access-logs-viewer@e2e.test'
  const password = 'Disposable-viewer-password'
  const created = await context.request.post('/api/users', {
    headers,
    data: { email, name: 'Access logs viewer', password, role: 'viewer' },
  })
  expect(created.status()).toBe(201)

  const viewerContext = await browser.newContext()
  try {
    const viewer = await viewerContext.newPage()
    const calls = trackLogRequests(viewer)
    await viewer.goto('/login')
    await viewer.getByLabel('Email').fill(email)
    await viewer.getByLabel('Password').fill(password)
    await viewer.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(viewer).toHaveURL(/\/dashboard$/)
    await expect(viewer.locator('aside').getByRole('link', { name: 'Access Logs' })).toHaveCount(0)

    await viewer.goto('/proxy-hosts')
    await expect(rowFor(viewer, domain)).toHaveCount(1)
    await expect(rowFor(viewer, domain).getByRole('link', { name: 'Access log' })).toHaveCount(0)

    await viewer.goto(`/access-logs?proxy_host=${host.id}`)
    await expect(viewer.getByRole('heading', { name: 'Access Logs' })).toHaveCount(0)
    await expect(viewer.getByText('/viewer-secret')).toHaveCount(0)
    await expect(viewer.getByText('203.0.113.91')).toHaveCount(0)

    const viewerHeaders = await apiHeaders(viewerContext)
    for (const path of ['/api/servers/1/access-logs', `/api/proxy-hosts/${host.id}/access-logs`]) {
      const response = await viewerContext.request.get(path, { headers: viewerHeaders })
      expect(response.status()).toBe(403)
    }
    expect(calls).toHaveLength(0)
  } finally {
    await viewerContext.close()
  }
})

test("each host list opens that host's own log, every column, newest first, on the controller and on an edge", async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-hosts-edge', async (target) => {
    for (const kind of hostKinds) {
      const own = `a-${kind}-${tag(target.id)}.hosts.access-logs.e2e.test`
      const sibling = `b-${kind}-${tag(target.id)}.hosts.access-logs.e2e.test`
      const host = await createHost(context, headers, kind, target.id, own)
      await createHost(context, headers, kind, target.id, sibling)
      await appendLines(target.accessLog, [
        accessLine(own, '/older-request?q=1', { secondsAgo: 120, clientIP: '203.0.113.31', status: 403, reason: 'Upstream' }),
        accessLine(own, '/newer-request?q=1', {
          secondsAgo: 60,
          method: 'POST',
          status: 201,
          clientIP: '203.0.113.32',
        }),
        accessLine(sibling, '/sibling-request', { secondsAgo: 30 }),
      ])
      await waitForRows(context, headers, target.id, own, 2)
      await waitForRows(context, headers, target.id, sibling, 1)

      await chooseServer(page, target.id)
      await page.goto(hostPaths[kind].list)
      const link = rowFor(page, own).getByRole('link', { name: 'Access log' })
      await expect(link).toBeVisible()
      await link.click()
      await expect(page).toHaveURL(
        new RegExp(`/access-logs\\?${hostPaths[kind].param}=${host.id}$`)
      )
      await expect(page.getByRole('heading', { name: 'Access Logs' })).toBeVisible()
      for (const name of columns) {
        await expect(page.getByRole('columnheader', { name, exact: true })).toBeVisible()
      }

      const newer = rowFor(page, '/newer-request')
      const older = rowFor(page, '/older-request')
      await expect(newer).toHaveCount(1)
      await expect(older).toHaveCount(1)
      await expect(older).toContainText('Upstream')
      await expect(newer).not.toContainText('Upstream')
      await expect(rowFor(page, '/sibling-request')).toHaveCount(0)
      await expect(rowFor(page, sibling)).toHaveCount(0)
      await expect(newer).toContainText(own)
      await expect(newer).toContainText('POST')
      await expect(newer).toContainText('201')
      await expect(newer).toContainText('203.0.113.32')
      await expect(newer).toContainText(/\d{1,2}:\d{2}/)
      await expect(newer).not.toContainText('q=1')
      await expect(older).not.toContainText('q=1')

      const rows = await rowTexts(page)
      const newerAt = rows.findIndex((text) => text.includes('/newer-request'))
      const olderAt = rows.findIndex((text) => text.includes('/older-request'))
      expect(newerAt).toBeGreaterThanOrEqual(0)
      expect(newerAt).toBeLessThan(olderAt)
    }
  })
})

test('no Access log link on a TLS-passthrough proxy host or a stream host, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-passthrough-edge', async (target) => {
    const plain = `plain-${tag(target.id)}.passthrough.access-logs.e2e.test`
    const passthrough = `tls-${tag(target.id)}.passthrough.access-logs.e2e.test`
    await createHost(context, headers, 'proxy', target.id, plain)
    await createHost(context, headers, 'proxy', target.id, passthrough, {
      forward_scheme: 'https',
      forward_port: 8443,
      tls_passthrough: true,
    })
    const port = target.id === 1 ? 39411 : 39412
    const stream = await context.request.post('/api/stream-hosts', {
      headers,
      data: {
        server_id: target.id,
        incoming_port: port,
        forward_host: '127.0.0.1',
        forward_port: 9411,
        protocol: 'tcp',
      },
    })
    expect([201, 502]).toContain(stream.status())

    await chooseServer(page, target.id)
    await page.goto('/proxy-hosts')
    await expect(rowFor(page, plain).getByRole('link', { name: 'Access log' })).toHaveCount(1)
    await expect(rowFor(page, passthrough)).toHaveCount(1)
    await expect(rowFor(page, passthrough).getByRole('link', { name: 'Access log' })).toHaveCount(0)

    await page.goto('/traffic-forwarding')
    await expect(rowFor(page, `:${port}`)).toHaveCount(1)
    await expect(page.getByRole('link', { name: 'Access log', exact: true })).toHaveCount(0)
  })
})

test('the server view narrows by Host and the Server filter switches servers', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  const local = await localTarget(context, headers)
  await forEachServer(context, headers, 'access-logs-filter-edge', async (target, edge) => {
    const other = target.id === 1 ? edge : local
    const first = `first-${tag(target.id)}.filter.access-logs.e2e.test`
    const second = `second-${tag(target.id)}.filter.access-logs.e2e.test`
    const elsewhere = `elsewhere-${tag(other.id)}-for-${tag(target.id)}.filter.access-logs.e2e.test`
    await createHost(context, headers, 'proxy', target.id, first)
    await createHost(context, headers, 'redirection', target.id, second)
    await createHost(context, headers, 'dead', other.id, elsewhere)
    await appendLines(target.accessLog, [
      accessLine(first, `/first-path-${tag(target.id)}`, { secondsAgo: 20 }),
      accessLine(second, `/second-path-${tag(target.id)}`, { secondsAgo: 10 }),
    ])
    await appendLines(other.accessLog, [
      accessLine(elsewhere, `/elsewhere-path-${tag(target.id)}`, { secondsAgo: 5 }),
    ])
    await waitForRows(context, headers, target.id, first)
    await waitForRows(context, headers, target.id, second)
    await waitForRows(context, headers, other.id, elsewhere)

    await openAccessLogs(page, `?server=${target.id}`)
    const server = page.getByLabel('Server', { exact: true })
    const hostFilter = page.getByLabel('Host', { exact: true })
    await expect(server).toHaveValue(String(target.id))
    await expect(rowFor(page, `/first-path-${tag(target.id)}`)).toHaveCount(1)
    await expect(rowFor(page, `/second-path-${tag(target.id)}`)).toHaveCount(1)
    await expect(rowFor(page, `/elsewhere-path-${tag(target.id)}`)).toHaveCount(0)

    await expect(hostFilter.locator('option').first()).toHaveText('All hosts')
    await expect(hostFilter.locator('option', { hasText: first })).toHaveCount(1)
    await expect(hostFilter.locator('option', { hasText: second })).toHaveCount(1)
    await expect(hostFilter.locator('option', { hasText: elsewhere })).toHaveCount(0)
    await hostFilter.selectOption({ label: first })
    await expect(rowFor(page, `/first-path-${tag(target.id)}`)).toHaveCount(1)
    await expect(rowFor(page, `/second-path-${tag(target.id)}`)).toHaveCount(0)
    await hostFilter.selectOption({ label: 'All hosts' })
    await expect(rowFor(page, `/second-path-${tag(target.id)}`)).toHaveCount(1)

    await server.selectOption({ label: other.name })
    await expect(rowFor(page, `/elsewhere-path-${tag(target.id)}`)).toHaveCount(1)
    await expect(rowFor(page, `/first-path-${tag(target.id)}`)).toHaveCount(0)
    await expect(rowFor(page, `/second-path-${tag(target.id)}`)).toHaveCount(0)
    await expect(hostFilter.locator('option', { hasText: elsewhere })).toHaveCount(1)
    await expect(hostFilter.locator('option', { hasText: first })).toHaveCount(0)
  })
})

test('Load older appends older pages until the log is exhausted, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-paging-edge', async (target) => {
    const domain = `paging-${tag(target.id)}.access-logs.e2e.test`
    const host = await createHost(context, headers, 'proxy', target.id, domain)
    // More rows than the largest page (500), written oldest first; /page-0 is newest.
    const total = 520
    const lines: string[] = []
    for (let i = total - 1; i >= 0; i--) {
      lines.push(accessLine(domain, `/page-${i}`, { secondsAgo: 30 + i }))
    }
    await appendLines(target.accessLog, lines)
    await waitForRows(context, headers, target.id, domain, 500)

    // Match the Path cell exactly: a row's text runs its cells together.
    const pathRow = (path: string) =>
      page.getByRole('row').filter({ has: page.getByRole('cell', { name: path, exact: true }) })
    const newest = pathRow('/page-0')
    const oldest = pathRow('/page-519')
    await openAccessLogs(page, `?proxy_host=${host.id}`)
    await expect(newest).toHaveCount(1)
    await expect(oldest).toHaveCount(0)
    const more = page.getByRole('button', { name: 'Load older' })
    await expect(more).toBeVisible()
    for (let click = 0; click < 20 && (await oldest.count()) === 0; click++) {
      const shown = await page.getByRole('row').count()
      await more.click()
      await expect.poll(() => page.getByRole('row').count()).toBeGreaterThan(shown)
    }
    await expect(oldest).toHaveCount(1)
    await expect(newest).toHaveCount(1)
    const rows = await rowTexts(page)
    expect(rows).toHaveLength(total)
    expect(rows.findIndex((text) => /\/page-0(?!\d)/.test(text))).toBe(0)
    expect(rows.findIndex((text) => /\/page-519(?!\d)/.test(text))).toBe(total - 1)
    await expect(more).toHaveCount(0)
  })
})

test('live tail adds new rows at the top and stops when switched off or the page is left', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  const requests = trackLogRequests(page)
  await forEachServer(context, headers, 'access-logs-tail-edge', async (target) => {
    const domain = `tail-${tag(target.id)}.access-logs.e2e.test`
    const host = await createHost(context, headers, 'proxy', target.id, domain)
    await appendLines(target.accessLog, [accessLine(domain, '/before-tail', { secondsAgo: 30 })])
    await waitForRows(context, headers, target.id, domain)

    await openAccessLogs(page, `?proxy_host=${host.id}`)
    await expect(rowFor(page, '/before-tail')).toHaveCount(1)
    const tail = page.getByRole('button', { name: 'Live tail' })
    await expect(tail).toHaveAttribute('aria-pressed', 'false')
    await tail.click()
    await expect(tail).toHaveAttribute('aria-pressed', 'true')

    await appendLines(target.accessLog, [accessLine(domain, '/while-tailing', { secondsAgo: 0 })])
    await expect(rowFor(page, '/while-tailing')).toHaveCount(1, { timeout: 8_000 })
    expect((await rowTexts(page))[0]).toContain('/while-tailing')
    expect(requests.some((url) => new URL(url).searchParams.has('after'))).toBe(true)

    await tail.click()
    await expect(tail).toHaveAttribute('aria-pressed', 'false')
    await appendLines(target.accessLog, [accessLine(domain, '/after-tail-off', { secondsAgo: 0 })])
    await page.waitForTimeout(6_000)
    await expect(rowFor(page, '/after-tail-off')).toHaveCount(0)

    await tail.click()
    await expect(tail).toHaveAttribute('aria-pressed', 'true')
    await expect(rowFor(page, '/after-tail-off')).toHaveCount(1, { timeout: 8_000 })
    await page.goto('/dashboard')
    await page.waitForTimeout(1_000)
    const afterLeaving = requests.length
    await page.waitForTimeout(5_000)
    expect(requests.length).toBe(afterLeaving)
  })
})

test('live tail stops itself after 10 minutes, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await page.clock.install()
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-tail-limit-edge', async (target) => {
    const domain = `tail-limit-${tag(target.id)}.access-logs.e2e.test`
    const host = await createHost(context, headers, 'proxy', target.id, domain)
    await openAccessLogs(page, `?proxy_host=${host.id}`)
    const tail = page.getByRole('button', { name: 'Live tail' })
    await tail.click()
    await expect(tail).toHaveAttribute('aria-pressed', 'true')
    await expect(page.getByText(texts.tailStopped)).toHaveCount(0)

    await page.clock.fastForward('09:00')
    await page.clock.runFor(2_000)
    await expect(tail).toHaveAttribute('aria-pressed', 'true')

    await page.clock.fastForward('01:30')
    await page.clock.runFor(2_000)
    await expect(page.getByText(texts.tailStopped)).toBeVisible()
    await expect(tail).toHaveAttribute('aria-pressed', 'false')
  })
})
