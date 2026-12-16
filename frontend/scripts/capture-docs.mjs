import { chromium, expect } from '@playwright/test'
import { mkdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { captureConfigurationDocs, captureParkedDomainDocs } from './capture-configuration-docs.mjs'

const output = fileURLToPath(new URL('../../docs/static/images/screenshots/', import.meta.url))
await mkdir(output, { recursive: true })
const browser = await chromium.launch()
const deadHostOnly = process.argv.includes('--dead-host-only')
const configurationOnly = process.argv.includes('--configuration-only')
try {
  const page = await browser.newPage({
    baseURL: 'http://127.0.0.1:18180',
    viewport: { width: 1440, height: 1100 },
    deviceScaleFactor: 1,
    reducedMotion: 'reduce',
  })
  const button = (name) => page.getByRole('button', { name: new RegExp('^' + name + '$', 'i') })
  const click = (name) => button(name).click()
  const fill = (placeholder, value) =>
    page.getByPlaceholder(placeholder, { exact: true }).fill(value)
  async function capture(name, { fullPage = false } = {}) {
    await page.evaluate(() => document.fonts.ready)
    await expect(page.getByRole('img', { name: 'PosternProxy', exact: true })).toBeVisible()
    await page
      .locator('input:focus, textarea:focus')
      .evaluateAll((inputs) => inputs.forEach((input) => input.blur()))
    await page.screenshot({ path: `${output}${name}.png`, animations: 'disabled', fullPage })
    console.log(`Captured ${name}`)
  }
  async function open(path) {
    await page.goto(path)
    await page.waitForLoadState('networkidle')
    await expect(page.getByText('Loading', { exact: true })).toBeHidden()
  }
  await page.goto('/login')
  await expect(button('Sign in')).toBeVisible()
  if (!deadHostOnly && !configurationOnly) await capture('login')
  await page.getByLabel('Email').fill('admin@e2e.test')
  await page.getByLabel('Password').fill('Disposable-browser-test-password')
  await click('Sign in')
  await expect(page).toHaveURL(/\/dashboard$/)

  if (configurationOnly) {
    await captureConfigurationDocs({ page, open, capture, click, fill })
  } else if (deadHostOnly) {
    await captureParkedDomainDocs({ page, open, capture, click, fill })
  } else {
    await open('/access-lists')
    if ((await page.getByText('Documentation network', { exact: true }).count()) === 0) {
      await page.getByRole('button', { name: 'Add Access List' }).click()
      await fill('Office Network', 'Documentation network')
      await page.getByRole('radio', { name: 'Client identity', exact: true }).check()
      await click('Add Rule')
      await fill('192.0.2.0/24', '192.0.2.0/24')
      const saved = page.waitForResponse(
        (r) => r.url().endsWith('/api/access-lists') && r.request().method() === 'POST'
      )
      await click('Create')
      expect((await saved).status()).toBe(201)
      await expect(page.getByRole('heading', { name: 'Add Access List' })).toBeHidden()
    }
    await page
      .getByRole('row')
      .filter({ hasText: 'Documentation network' })
      .first()
      .getByRole('button', { name: 'Edit', exact: true })
      .click()
    await capture('access-list')
    await click('Cancel')
    await page.getByRole('button', { name: 'Add Access List' }).click()
    await fill('Office Network', 'CDN origin access')
    await page.getByRole('radio', { name: 'Connection source', exact: true }).check()
    await page.getByLabel('Provider', { exact: true }).selectOption('cloudflare')
    await click('Use snapshot')
    await expect(page.getByText(/22 ranges/)).toBeVisible()
    await page.getByText('Add from URL', { exact: true }).scrollIntoViewIfNeeded()
    await capture('access-list-feeds')
    await click('Cancel')

    await open('/trusted-proxies')
    await click('Edit')
    await page.locator('select').selectOption('cloudflare')
    await page.getByRole('button', { name: 'Apply snapshot' }).click()
    await expect(page.locator('textarea')).not.toHaveValue('')
    await capture('trusted-proxies')
    await click('Cancel')

    await open('/proxy-hosts')
    await page.getByRole('button', { name: 'Add Proxy Host' }).click()
    await fill('example.com', 'app.example.com')
    await page.getByPlaceholder('example.com', { exact: true }).press('Enter')
    await fill('192.168.1.10', '192.0.2.10')
    await fill('80', '8080')
    await capture('proxy-host')
    await click('Advanced Settings')
    await click('Upstreams')
    for (const address of ['192.0.2.11', '192.0.2.12']) {
      await click('Add Backend')
      await page.getByPlaceholder('192.168.1.11').last().fill(address)
    }
    await capture('load-balancing')
    await click('Locations')
    for (const [path, port] of [
      ['/api', '4000'],
      ['/', '3000'],
    ]) {
      await click('Add Location')
      await page.getByPlaceholder('/api', { exact: true }).last().fill(path)
      await page.getByPlaceholder('backend-host').last().fill('192.0.2.20')
      await page.locator('input[type="number"]').last().fill(port)
    }
    await capture('locations')
    await click('Ssl')
    await capture('ssl-tls')
    await click('Health')
    await page.getByRole('checkbox', { name: 'Enable Health Checks' }).check()
    await fill('/health', '/health')
    await capture('health-checks')
    await click('Security')
    await page.getByRole('checkbox', { name: 'Enable Rate Limiting' }).check()
    await fill('100', '100')
    await fill('1m', '1m')
    await page.getByPlaceholder('1m', { exact: true }).scrollIntoViewIfNeeded()
    await capture('rate-limiting')
    await page.getByRole('checkbox', { name: 'Enable Rate Limiting' }).uncheck()
    await page.getByRole('checkbox', { name: 'TLS Passthrough' }).check()
    await page.getByRole('checkbox', { name: 'TLS Passthrough' }).scrollIntoViewIfNeeded()
    await capture('tls-passthrough')
    await page.getByRole('checkbox', { name: 'TLS Passthrough' }).uncheck()
    await click('Errors')
    await page
      .locator('textarea')
      .first()
      .fill(
        '<!doctype html>\n<html lang="en">\n<head><title>Service unavailable</title></head>\n<body><h1>Please try again shortly</h1></body>\n</html>'
      )
    await capture('custom-error-pages')
    await click('Headers')
    await page.getByRole('button', { name: 'X-Frame-Options DENY' }).click()
    await page.getByRole('button', { name: 'Hide Server header' }).click()
    await capture('custom-headers')
    await click('Cancel')

    await open('/redirection-hosts')
    await page.getByRole('button', { name: 'Add Redirect Rule' }).click()
    await fill('old-domain.com', 'old.example.com')
    await page.getByPlaceholder('old-domain.com').press('Enter')
    await fill('new-domain.com', 'www.example.com')
    await capture('redirection-host')
    await click('Cancel')
    await open('/traffic-forwarding')
    await page.getByRole('button', { name: 'Add Rule' }).click()
    await fill('8080', '15432')
    await fill('192.168.1.50', '192.0.2.30')
    await fill('5432', '5432')
    await capture('traffic-forwarding')
    await click('Cancel')
    await open('/users')
    await click('Add User')
    await fill('Jane Smith', 'Example Operator')
    await fill('jane@example.com', 'operator@example.com')
    await capture('user')
    await click('Cancel')
    await open('/access-tokens')
    await click('New Token')
    await fill('e.g. GitHub Actions deploy', 'Documentation monitoring')
    await page.getByRole('checkbox', { name: 'Write', exact: false }).uncheck()
    await page.getByText('30 days', { exact: true }).click()
    await capture('access-token')
    await click('Cancel')
    await open('/servers')
    await expect(page.getByText('Local', { exact: true }).first()).toBeVisible()
    await capture('servers')
    await page.getByRole('button', { name: 'Add Server' }).click()
    await fill('prod-proxy-01', 'Example remote server')
    await fill('203.0.113.10', '192.0.2.40')
    await capture('add-server')
    await click('Cancel')

    await open('/certificates')
    await page.getByRole('button', { name: /Upload Certificate/ }).click()
    await fill('Internal CA Wildcard', 'Example application certificate')
    await fill('example.com', 'app.example.com')
    await page.getByPlaceholder('example.com', { exact: true }).press('Enter')
    await capture('certificate-upload')
    await click('Cancel')

    await open('/proxy-hosts')
    if ((await page.getByText('history.example.com', { exact: true }).count()) === 0) {
      await page.getByRole('button', { name: 'Add Proxy Host' }).click()
      await fill('example.com', 'history.example.com')
      await page.getByPlaceholder('example.com', { exact: true }).press('Enter')
      await fill('192.168.1.10', '192.0.2.10')
      await fill('80', '8080')
      await click('Create')
      await expect(page.getByRole('heading', { name: 'Add Proxy Host' })).toBeHidden()
    }
    for (const port of ['8081', '8082']) {
      await page
        .getByRole('row')
        .filter({ hasText: 'history.example.com' })
        .getByRole('button', { name: 'Edit', exact: true })
        .click()
      await fill('80', port)
      await click('Save Changes')
      await expect(page.getByRole('heading', { name: 'Edit Proxy Host' })).toBeHidden()
    }
    await page.getByTitle('Configuration History', { exact: true }).click()
    await expect(page.getByText('Updated', { exact: true }).first()).toBeVisible()
    await capture('config-history')
    await open('/dashboard')
    await expect(page.getByText('Total active routes')).toBeVisible()
    await capture('dashboard')
    await captureConfigurationDocs({ page, open, capture, click, fill })
  }
} finally {
  await browser.close()
}
