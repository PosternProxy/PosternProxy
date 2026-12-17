import { expect, test } from '@playwright/test'
import { apiHeaders, findProxyHost, login } from './helpers'

test.use({ extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.24' } })

test('system error pages persist and can be reset to the built-in defaults', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await page.getByRole('link', { name: 'System Pages', exact: true }).click()
  await page.getByLabel('502 Bad Gateway', { exact: true }).fill('<h1>System gateway page</h1>')
  await page
    .getByLabel('503 Service Unavailable', { exact: true })
    .fill('<h1>System maintenance page</h1>')
  await page.getByRole('button', { name: 'Save System Pages' }).click()
  await expect(page.getByRole('alert')).toContainText('Configuration saved')
  const stored = await context.request.get('/api/settings', { headers })
  expect(await stored.json()).toMatchObject({
    error_page_502: '<h1>System gateway page</h1>',
    error_page_503: '<h1>System maintenance page</h1>',
  })
  await page.reload()
  await expect(page.getByLabel('503 Service Unavailable', { exact: true })).toHaveValue(
    '<h1>System maintenance page</h1>'
  )
  for (const button of await page
    .getByRole('button', { name: 'Use built-in page', exact: true })
    .all())
    await button.click()
  await page.getByRole('button', { name: 'Save System Pages' }).click()
  await expect(page.getByRole('alert')).toContainText('Configuration saved')
  const reset = await context.request.get('/api/settings', { headers })
  expect(await reset.json()).toMatchObject({ error_page_502: '', error_page_503: '' })
})

test('disable dialog persists 503 choice and reports a failed application', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'disable-503.e2e.test'
  const created = await context.request.post('/api/proxy-hosts', {
    headers,
    data: {
      domain_names: [domain],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 8080,
      http_only: true,
      error_pages: { '503': '<h1>Host maintenance</h1>' },
    },
  })
  expect(created.status()).toBe(502)
  await page.goto('/proxy-hosts')
  const row = page.getByRole('row').filter({ hasText: domain })
  await row.getByRole('button', { name: 'Enabled', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Disable Proxy Host' })
  await expect(
    dialog.getByText('Uses this host’s custom 503 page.', { exact: false })
  ).toBeVisible()
  await dialog.getByRole('radio', { name: 'Return HTTP 503 Service Unavailable' }).check()
  await dialog.getByRole('button', { name: 'Disable Host', exact: true }).click()
  await expect(dialog.getByRole('alert')).toContainText('Configuration saved')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    enabled: false,
    disabled_503: true,
  })
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(row.getByRole('button', { name: 'Disabled · 503', exact: true })).toBeVisible()
  await row.getByRole('button', { name: 'Disabled · 503', exact: true }).click()
  await expect(page.getByText('Configuration saved', { exact: false })).toBeVisible()
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    enabled: true,
    disabled_503: true,
  })
  await row.getByRole('button', { name: 'Enabled', exact: true }).click()
  await expect(
    dialog.getByRole('radio', { name: 'Return HTTP 503 Service Unavailable' })
  ).toBeChecked()
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
})
