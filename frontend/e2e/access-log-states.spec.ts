import { expect, test, type Route } from '@playwright/test'
import {
  accessLine,
  appendLines,
  createHost,
  notice,
  openAccessLogs,
  rowFor,
  texts,
  waitForRows,
  type AccessLogAnswer,
} from './access-log-fixtures'
import { apiHeaders, login } from './helpers'
import { forEachServer, localTarget, serverOnline, startEdge } from './servers'

// Each journey runs on two servers and starts a real agent.
test.describe.configure({ timeout: 180_000 })

function tag(serverID: number) {
  return serverID === 1 ? 'local' : 'edge'
}

// A non-ok answer as the API gives it. It carries a row the page must not show,
// because only an ok answer has rows that are current.
function answer(state: string, serverID: number): AccessLogAnswer {
  return {
    state,
    log_queue_stats: { requests_refused: 3, responses_dropped: 2 },
    rows: [
      {
        time: new Date().toISOString(),
        host: 'stale.access-logs.e2e.test',
        method: 'GET',
        path: '/must-not-show',
        status: 200,
        duration_ms: 1,
        bytes: 9,
        client_ip: '192.0.2.99',
      },
    ],
    server_id: serverID,
    mask_client_ip: false,
    logging_enabled: true,
  }
}

test('loading, empty and request-failed states, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-states-edge', async (target) => {
    const quiet = await createHost(
      context,
      headers,
      'proxy',
      target.id,
      `quiet-${tag(target.id)}.states.access-logs.e2e.test`
    )
    const withRow = `with-row-${tag(target.id)}.states.access-logs.e2e.test`
    const logged = await createHost(context, headers, 'proxy', target.id, withRow)
    await appendLines(target.accessLog, [accessLine(withRow, '/state-row', { secondsAgo: 5 })])
    await waitForRows(context, headers, target.id, withRow)

    const pattern = `**/api/proxy-hosts/${quiet.id}/access-logs**`
    let release: () => void = () => {}
    const held = new Promise<void>((done) => {
      release = done
    })
    await page.route(pattern, async (route) => {
      await held
      await route.continue()
    })
    try {
      await page.goto(`/access-logs?proxy_host=${quiet.id}`)
      await expect(notice(page, texts.loading)).toBeVisible()
      await expect(page.locator('[aria-busy="true"]').first()).toBeVisible()
      release()
      await expect(notice(page, texts.loading)).toHaveCount(0)
      await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
      await expect(notice(page, texts.empty)).toBeVisible()
    } finally {
      release()
      await page.unroute(pattern)
    }

    await openAccessLogs(page, `?proxy_host=${logged.id}`)
    await expect(rowFor(page, '/state-row')).toHaveCount(1)
    await expect(notice(page, texts.empty)).toHaveCount(0)

    const failing = `**/api/proxy-hosts/${logged.id}/access-logs**`
    await page.route(failing, (route) =>
      route.fulfill({ status: 500, json: { error: 'failed to read access log' } })
    )
    try {
      await page.reload()
      await expect(page.getByRole('alert').filter({ hasText: texts.failed })).toBeVisible()
      await expect(rowFor(page, '/state-row')).toHaveCount(0)
    } finally {
      await page.unroute(failing)
    }
  })
})

test('busy, agent-too-old and unavailable answers show their notice and no rows; Retry asks again', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-refusals-edge', async (target) => {
    const domain = `refusals-${tag(target.id)}.access-logs.e2e.test`
    const host = await createHost(context, headers, 'proxy', target.id, domain)
    await appendLines(target.accessLog, [accessLine(domain, '/real-row', { secondsAgo: 5 })])
    await waitForRows(context, headers, target.id, domain)
    const pattern = `**/api/proxy-hosts/${host.id}/access-logs**`

    for (const [state, text, retry] of [
      ['busy', texts.busy, true],
      ['unavailable', texts.unavailable, true],
      ['agent_too_old', texts.tooOld, false],
    ] as const) {
      await test.step(state, async () => {
        let asked = 0
        await page.route(pattern, (route: Route) => {
          asked++
          return route.fulfill({ json: answer(state, target.id) })
        })
        try {
          await openAccessLogs(page, `?proxy_host=${host.id}`)
          await expect(notice(page, text)).toBeVisible()
          await expect(page.getByText('Log requests refused: 3. Log responses dropped: 2.')).toBeVisible()
          await expect(rowFor(page, '/must-not-show')).toHaveCount(0)
          await expect(rowFor(page, '/real-row')).toHaveCount(0)
          const retryButton = page.getByRole('button', { name: 'Retry', exact: true })
          if (!retry) {
            await expect(retryButton).toHaveCount(0)
            return
          }
          const before = asked
          await retryButton.click()
          await expect.poll(() => asked).toBeGreaterThan(before)
          await expect(notice(page, text)).toBeVisible()
          await page.unroute(pattern)
          await retryButton.click()
          await expect(rowFor(page, '/real-row')).toHaveCount(1)
          await expect(notice(page, text)).toHaveCount(0)
        } finally {
          await page.unroute(pattern)
        }
      })
    }

    await test.step('a non-ok answer switches live tail off', async () => {
      await openAccessLogs(page, `?proxy_host=${host.id}`)
      await expect(rowFor(page, '/real-row')).toHaveCount(1)
      const tail = page.getByRole('button', { name: 'Live tail' })
      await tail.click()
      await expect(tail).toHaveAttribute('aria-pressed', 'true')
      await page.route(pattern, (route) => route.fulfill({ json: answer('busy', target.id) }))
      try {
        await expect(notice(page, texts.busy)).toBeVisible({ timeout: 8_000 })
        await expect(tail).toHaveAttribute('aria-pressed', 'false')
        await expect(rowFor(page, '/real-row')).toHaveCount(0)
      } finally {
        await page.unroute(pattern)
      }
    })
  })
})

test('an offline edge says so and shows none of its rows; the controller uses the same words', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  const local = await localTarget(context, headers)

  const localHost = await createHost(
    context,
    headers,
    'proxy',
    local.id,
    'stopped-local.access-logs.e2e.test'
  )
  const localPattern = `**/api/proxy-hosts/${localHost.id}/access-logs**`
  await page.route(localPattern, (route) => route.fulfill({ json: answer('offline', local.id) }))
  try {
    await openAccessLogs(page, `?proxy_host=${localHost.id}`)
    await expect(notice(page, texts.offline)).toBeVisible()
    await expect(rowFor(page, '/must-not-show')).toHaveCount(0)
  } finally {
    await page.unroute(localPattern)
  }

  const edge = await startEdge(context, headers, 'access-logs-stopped-edge')
  try {
    const domain = 'stopped-edge.access-logs.e2e.test'
    const host = await createHost(context, headers, 'proxy', edge.id, domain)
    await appendLines(edge.accessLog, [accessLine(domain, '/stored-on-edge', { secondsAgo: 5 })])
    await waitForRows(context, headers, edge.id, domain)
    await openAccessLogs(page, `?proxy_host=${host.id}`)
    await expect(rowFor(page, '/stored-on-edge')).toHaveCount(1)
    await expect(notice(page, texts.offline)).toHaveCount(0)

    await edge.stopAgent()
    await expect
      .poll(() => serverOnline(context, headers, edge.id), { timeout: 20_000 })
      .toBe(false)
    for (const query of [`?proxy_host=${host.id}`, `?server=${edge.id}`]) {
      await openAccessLogs(page, query)
      await expect(notice(page, texts.offline)).toBeVisible()
      await expect(rowFor(page, '/stored-on-edge')).toHaveCount(0)
    }
  } finally {
    await edge.cleanup()
  }
})

test('a host with logging off says so and still shows its rows, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-logging-off-edge', async (target) => {
    const off = `off-${tag(target.id)}.logging.access-logs.e2e.test`
    const on = `on-${tag(target.id)}.logging.access-logs.e2e.test`
    const offHost = await createHost(context, headers, 'redirection', target.id, off)
    const onHost = await createHost(context, headers, 'redirection', target.id, on, {
      access_log_enabled: true,
    })
    expect(offHost.access_log_enabled).toBe(false)
    expect(onHost.access_log_enabled).toBe(true)
    await appendLines(target.accessLog, [
      accessLine(off, '/written-while-on', { secondsAgo: 10 }),
      accessLine(on, '/logged-now', { secondsAgo: 5 }),
    ])
    await waitForRows(context, headers, target.id, off)
    await waitForRows(context, headers, target.id, on)

    await openAccessLogs(page, `?redirection_host=${offHost.id}`)
    await expect(notice(page, texts.loggingOff)).toBeVisible()
    await expect(rowFor(page, '/written-while-on')).toHaveCount(1)

    await openAccessLogs(page, `?redirection_host=${onHost.id}`)
    await expect(rowFor(page, '/logged-now')).toHaveCount(1)
    await expect(notice(page, texts.loggingOff)).toHaveCount(0)
  })
})
