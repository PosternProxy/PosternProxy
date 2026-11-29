import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import { apiHeaders, findProxyHost, login } from './helpers'
import { certPem, keyPem } from './testdata/cert-fixture'

test.use({ extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.22' } })

async function fillNewHost(page: Page, domain: string) {
  await page.goto('/proxy-hosts')
  await page.getByRole('button', { name: 'Add Proxy Host' }).click()
  const domains = page.getByPlaceholder('example.com')
  await domains.fill(domain)
  await domains.press('Enter')
  await page.getByPlaceholder('192.168.1.10').fill('127.0.0.1')
  await page.getByPlaceholder('80').fill('8080')
}

async function saveHost(page: Page, name: 'Create' | 'Save Changes') {
  const response = page.waitForResponse(
    (res) => ['POST', 'PUT'].includes(res.request().method()) && res.url().includes('/api/proxy-hosts')
  )
  await page.getByRole('button', { name, exact: true }).click()
  expect((await response).status()).toBe(502)
  await expect(page.getByText('Configuration saved, but server')).toBeVisible()
}

async function seedHost(
  context: BrowserContext,
  headers: Record<string, string>,
  domain: string,
  options: {
    ssl_forced?: boolean
    certificate_id?: number
    hsts_enabled?: boolean
    hsts_subdomains?: boolean
    tls_passthrough?: boolean
  } = {}
) {
  const response = await context.request.post('/api/proxy-hosts', {
    headers,
    data: {
      domain_names: [domain], forward_scheme: 'http', forward_host: '127.0.0.1',
      forward_port: 8080, ssl_forced: false, http_only: false, ...options,
    },
  })
  expect(response.status()).toBe(502)
}

test('default Auto HTTPS creates a TLS host without changing the upstream scheme', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'ssl-default.e2e.test'
  await fillNewHost(page, domain)
  await saveHost(page, 'Create')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    ssl_forced: true, http_only: false, certificate_id: null, forward_scheme: 'http',
  })
})

test('HTTP Only clears forced HTTPS on an existing automatic TLS host', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'ssl-http-only.e2e.test'
  await seedHost(context, headers, domain, { ssl_forced: true })
  await page.goto('/proxy-hosts')
  await page.getByRole('row').filter({ hasText: domain }).getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByRole('button', { name: /^HTTP Only/ }).click()
  await saveHost(page, 'Save Changes')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    ssl_forced: false, http_only: true, certificate_id: null,
  })
})

test('legacy HTTP hosts are labelled HTTP and remain HTTP after unrelated edits', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'ssl-legacy-http.e2e.test'
  await seedHost(context, headers, domain)
  await page.goto('/proxy-hosts')
  const row = page.getByRole('row').filter({ hasText: domain })
  await expect(row.getByText('HTTP', { exact: true })).toBeVisible()
  await expect(row.getByText('Auto', { exact: true })).toHaveCount(0)
  await row.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByRole('button', { name: /^HTTP Only/ })).toHaveClass(/border-indigo-500/)
  await page.getByPlaceholder('80').fill('9090')
  await saveHost(page, 'Save Changes')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    ssl_forced: false, http_only: false, certificate_id: null, forward_port: 9090,
  })
})

for (const advanced of [false, true]) {
  test(`selecting Auto HTTPS enables TLS from the ${advanced ? 'advanced' : 'basic'} form`, async ({ page, context }) => {
    await login(page)
    const headers = await apiHeaders(context)
    const domain = `ssl-enable-${advanced ? 'advanced' : 'basic'}.e2e.test`
    await seedHost(context, headers, domain)
    const original = await findProxyHost(context, headers, domain)
    await page.goto('/proxy-hosts')
    await page.getByRole('row').filter({ hasText: domain }).getByRole('button', { name: 'Edit', exact: true }).click()
    if (advanced) {
      await page.getByRole('button', { name: 'Advanced Settings' }).click()
      await page.getByRole('button', { name: 'ssl', exact: true }).click()
    }
    await page.getByRole('button', { name: /^HTTP Only/ }).click()
    await page.getByRole('button', { name: /^Auto HTTPS/ }).click()
    await saveHost(page, 'Save Changes')
    expect(await findProxyHost(context, headers, domain)).toMatchObject({
      id: original?.id, ssl_forced: true, http_only: false, certificate_id: null,
    })
  })
}

test('custom certificate and HSTS survive edits and are cleared by HTTP Only', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'cert-upload.e2e.test'
  const upload = await context.request.post('/api/certificates/upload', {
    headers,
    multipart: {
      name: 'ssl-mode-custom-cert', domain_names: JSON.stringify([domain]),
      cert_file: { name: 'cert.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(certPem) },
      key_file: { name: 'key.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(keyPem) },
    },
  })
  expect(upload.status()).toBe(201)
  const certificate = await upload.json() as { id: number }
  await seedHost(context, headers, domain, {
    certificate_id: certificate.id, hsts_enabled: true, hsts_subdomains: true,
  })
  await page.goto('/proxy-hosts')
  await page.getByRole('row').filter({ hasText: domain }).getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByRole('button', { name: /^Custom Cert/ })).toHaveClass(/border-indigo-500/)
  await page.getByPlaceholder('80').fill('9090')
  await saveHost(page, 'Save Changes')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    certificate_id: certificate.id, ssl_forced: false, http_only: false,
    hsts_enabled: true, hsts_subdomains: true, forward_port: 9090,
  })

  await page.getByRole('button', { name: /^HTTP Only/ }).click()
  await saveHost(page, 'Save Changes')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    certificate_id: null, ssl_forced: false, http_only: true,
    hsts_enabled: false, hsts_subdomains: false,
  })
})

test('TLS passthrough survives an unrelated host edit', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const domain = 'ssl-passthrough.e2e.test'
  await seedHost(context, headers, domain, { tls_passthrough: true })
  await page.goto('/proxy-hosts')
  const row = page.getByRole('row').filter({ hasText: domain })
  await expect(row.getByText('Passthrough', { exact: true })).toBeVisible()
  await row.getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByPlaceholder('80').fill('9443')
  await saveHost(page, 'Save Changes')
  expect(await findProxyHost(context, headers, domain)).toMatchObject({
    tls_passthrough: true, ssl_forced: false, http_only: false,
    certificate_id: null, forward_port: 9443,
  })
})
