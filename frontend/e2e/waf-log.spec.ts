import { expect, test } from '@playwright/test'
import { apiHeaders, login } from './helpers'

test('WAF matches page filters by server and proxy host', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'ui-waf-log.e2e.test'
  const created = await context.request.post('/api/proxy-hosts', {
    headers,
    data: {
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 8080,
    },
  })
  expect([201, 502]).toContain(created.status())

  const events = await context.request.get('/api/waf-events', { headers })
  expect(events.status()).toBe(200)
  const body = (await events.json()) as { data: unknown[]; total: number }
  expect(Array.isArray(body.data)).toBe(true)
  expect(body.total).toBeGreaterThanOrEqual(0)

  await page.goto('/waf-log')
  await expect(page.getByRole('heading', { name: 'WAF Matches' })).toBeVisible()
  await expect(page.getByText('No WAF matches in this filter.')).toBeVisible()
  await page.getByLabel('Server').selectOption({ label: 'Local' })
  const host = page.getByLabel('Proxy host')
  await expect(host.locator('option', { hasText: domain })).toHaveCount(1)
  await host.selectOption({ label: domain })
  await expect(page.getByText('No WAF matches in this filter.')).toBeVisible()
})
