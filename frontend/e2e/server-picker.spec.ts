import { expect, test } from '@playwright/test'
import { apiHeaders, login } from './helpers'

test.use({ extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.31' } })

test('a remote server can be selected without its backdrop blocking the menu', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const created = await context.request.post('/api/servers', {
    headers, data: { name: 'picker-test-node', hostname: '127.0.0.1', deployment_type: 'manual' },
  })
  expect(created.status()).toBe(201)
  const { id } = await created.json() as { id: number }
  await created.dispose()
  try {
    const servers = await context.request.get('/api/servers', { headers })
    const records = await servers.json() as { id: number; name: string; is_local: boolean }[]
    await servers.dispose()
    const local = records.find((server) => server.is_local)
    expect(local).toBeDefined()
    await page.goto('/proxy-hosts')
    await page.locator('aside').getByRole('button', { name: local!.name, exact: true }).click()
    const selected = page.waitForRequest((request) => {
      const url = new URL(request.url())
      return url.pathname === '/api/proxy-hosts' && url.searchParams.get('server_id') === String(id)
    })
    await page.getByRole('button', { name: 'picker-test-node', exact: true }).click({ timeout: 5000 })
    await selected
    await expect(page.locator('aside').getByRole('button', { name: 'picker-test-node', exact: true })).toBeVisible()
    await expect(page.getByRole('button', { name: local!.name, exact: true })).toHaveCount(0)
  } finally {
    const removed = await context.request.delete(`/api/servers/${id}`, { headers })
    try { expect(removed.status()).toBe(204) } finally { await removed.dispose() }
  }
})
