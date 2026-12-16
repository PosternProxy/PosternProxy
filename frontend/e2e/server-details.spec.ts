import { expect, test } from '@playwright/test'
import { apiHeaders, login } from './helpers'

test.use({ extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.25' } })

test('local server has a reloadable configuration page and reports saved HTTP/2 changes', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await page.goto('/servers')
  const local = page.getByRole('row').filter({ hasText: '(controller)' })
  const configure = local.getByRole('link', { name: /^Configure / })
  await expect(configure).toHaveAttribute('title', /^Configure /)
  await expect(local.getByRole('button')).toHaveCount(0)
  await configure.click()
  await expect(page).toHaveURL(/\/servers\/1$/)
  await expect(page.getByRole('region', { name: 'Overview', exact: true })).toContainText(
    'Controller version'
  )
  await expect(page.getByRole('region', { name: 'Agent maintenance', exact: true })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Edit Server', exact: true })).toHaveCount(0)
  const protocol = page.getByRole('switch', { name: 'HTTP/2', exact: true })
  const before = await protocol.getAttribute('aria-checked')
  await protocol.click()
  await expect(page.getByRole('alert')).toContainText('Configuration saved')
  await expect(protocol).toHaveAttribute('aria-checked', before === 'true' ? 'false' : 'true')
  await page.reload()
  await expect(protocol).toHaveAttribute('aria-checked', before === 'true' ? 'false' : 'true')
  await page.getByRole('button', { name: 'TLS Validation', exact: true }).click()
  await expect(page.getByRole('heading', { name: /^TLS Validation —/ })).toBeVisible()
  await page.getByRole('button', { name: 'Cancel', exact: true }).click()
  const restored = await context.request.put('/api/servers/1/http2', {
    headers,
    data: { enabled: before === 'true' },
  })
  expect(restored.status()).toBe(502)
  await page.getByRole('link', { name: 'All servers', exact: false }).click()
  await expect(page).toHaveURL(/\/servers$/)
  await page.goto('/servers/999999')
  await expect(page.getByText('Server not found.', { exact: false })).toBeVisible()
})

test('remote configuration keeps maintenance actions off the list and supports edit and removal', async ({
  page,
  context,
}, testInfo) => {
  await login(page)
  const headers = await apiHeaders(context)
  const response = await context.request.post('/api/servers', {
    headers,
    data: { name: 'Configuration example', hostname: '192.0.2.25', deployment_type: 'manual' },
  })
  expect(response.status()).toBe(201)
  const server = (await response.json()) as { id: number }
  await page.goto('/servers')
  const row = page.getByRole('row').filter({ hasText: 'Configuration example' })
  await expect(
    row.getByRole('link', { name: 'Configure Configuration example', exact: true })
  ).toBeVisible()
  await expect(
    row.getByRole('button', { name: 'Re-sync Configuration example', exact: true })
  ).toBeDisabled()
  await expect(row.getByRole('button', { name: 'Rotate enrollment', exact: true })).toHaveCount(0)
  await row.getByRole('link', { name: 'Configuration example', exact: true }).click()
  await expect(page).toHaveURL(new RegExp(`/servers/${server.id}$`))
  await expect(
    page.getByRole('region', { name: 'Connection settings', exact: true })
  ).toContainText('Manually enrolled agent')
  await expect(page.getByRole('button', { name: 'Redeploy', exact: true })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Rotate enrollment', exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Re-sync', exact: true })).toBeDisabled()
  await page.screenshot({ path: testInfo.outputPath('server-configuration.png'), fullPage: true })
  await page.getByRole('button', { name: 'Edit Server', exact: true }).click()
  const edit = page.getByRole('heading', { name: 'Edit Server', exact: true }).locator('../..')
  await edit.locator('input[type=text]').first().fill('Updated configuration example')
  await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'Updated configuration example', exact: true })
  ).toBeVisible()
  await page.reload()
  await expect(
    page.getByRole('heading', { name: 'Updated configuration example', exact: true })
  ).toBeVisible()
  await page.getByRole('button', { name: 'Remove Server', exact: true }).click()
  await page.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(page).toHaveURL(new RegExp(`/servers/${server.id}$`))
  await page.getByRole('button', { name: 'Remove Server', exact: true }).click()
  await page
    .getByRole('heading', { name: 'Remove Server', exact: true })
    .locator('..')
    .getByRole('button', { name: 'Remove Server', exact: true })
    .click()
  await expect(page).toHaveURL(/\/servers$/)
  await expect(
    page.getByRole('row').filter({ hasText: 'Updated configuration example' })
  ).toHaveCount(0)
})
