import { createHmac, randomUUID } from 'node:crypto'
import { expect, test, type Page } from '@playwright/test'
import { apiHeaders, login } from './helpers'

function authenticatorCode(secret: string, stepOffset = 0): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let value = 0
  let bits = 0
  const bytes: number[] = []
  for (const letter of secret.replace(/=+$/, '').toUpperCase()) {
    const digit = alphabet.indexOf(letter)
    if (digit < 0) throw new Error('Invalid enrollment secret')
    value = (value << 5) | digit
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((value >>> bits) & 255)
    }
  }
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + stepOffset))
  const digest = createHmac('sha1', Buffer.from(bytes)).update(counter).digest()
  const offset = digest[digest.length - 1]! & 15
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

async function signOut(page: Page): Promise<void> {
  await page.locator('header').getByRole('button').first().click()
  await page.getByRole('button', { name: 'Logout', exact: true }).click()
  await expect(page).toHaveURL(/\/login$/)
}

async function passwordStep(page: Page, email: string, password: string): Promise<void> {
  await page.goto('/login')
  await page.getByLabel('Email', { exact: true }).fill(email)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
}

test('local account enrolls MFA and signs in with TOTP and a single-use recovery code', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  const email = `mfa-${randomUUID()}@example.com`
  const password = 'Disposable-authenticator-test-password'
  const created = await context.request.post('/api/users/', {
    headers,
    data: { email, password, name: 'MFA Browser', role: 'viewer' },
  })
  expect(created.status()).toBe(201)
  await signOut(page)
  await passwordStep(page, email, password)
  await expect(page).toHaveURL(/\/dashboard$/)

  await page.goto('/account/security')
  await expect(page.getByText('Authenticator not enabled', { exact: true })).toBeVisible()
  await page.getByLabel('Current password').fill(password)
  await page.getByRole('button', { name: 'Enroll authenticator', exact: true }).click()
  const secretElement = page.getByTestId('totp-secret')
  await expect(secretElement).toBeVisible()
  const secret = (await secretElement.innerText()).trim()
  await expect(page.getByRole('img', { name: 'Authenticator enrollment QR code' })).toBeVisible()
  await page.getByLabel('Authenticator code').fill(authenticatorCode(secret, -1))
  await page.getByRole('button', { name: 'Confirm enrollment', exact: true }).click()
  await expect(page.getByText('Authenticator enabled', { exact: true })).toBeVisible()
  const recoveryElement = page.getByTestId('recovery-codes')
  await expect(recoveryElement).toBeVisible()
  const codes = (await recoveryElement.innerText()).trim().split(/\s+/)
  expect(codes).toHaveLength(10)
  const recoveryCode = codes[0]!
  await page.getByRole('button', { name: 'I saved my codes', exact: true }).click()
  await expect(recoveryElement).toHaveCount(0)
  await page.reload()
  await expect(recoveryElement).toHaveCount(0)

  await signOut(page)
  await passwordStep(page, email, password)
  await expect(page.getByLabel('Authenticator code')).toBeVisible()
  await expect(page).toHaveURL(/\/login$/)
  await page.getByLabel('Authenticator code').fill(authenticatorCode(secret))
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page).toHaveURL(/\/dashboard$/)

  await signOut(page)
  await passwordStep(page, email, password)
  await page.getByRole('button', { name: 'Use a recovery code', exact: true }).click()
  await page.getByLabel('Recovery code', { exact: true }).fill(recoveryCode)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
  await page.goto('/account/security')
  await expect(page.getByText('9 recovery codes remaining', { exact: true })).toBeVisible()

  await signOut(page)
  await passwordStep(page, email, password)
  await page.getByRole('button', { name: 'Use a recovery code', exact: true }).click()
  await page.getByLabel('Recovery code', { exact: true }).fill(recoveryCode)
  const failedVerification = page.waitForResponse(
    (response) => response.url().endsWith('/api/auth/mfa/verify') && response.request().method() === 'POST'
  )
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  expect((await failedVerification).status()).toBe(401)
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByLabel('Recovery code', { exact: true })).toBeVisible()
})

test('administrator saves disabled OIDC configuration and explicit role mappings without exposing its secret', async ({
  page,
  context,
}) => {
  await login(page)
  await page.goto('/settings')
  const sso = page.getByRole('region', { name: 'Single sign-on', exact: true })
  await expect(sso.getByLabel('Enable OIDC')).toBeVisible()
  await sso.getByLabel('Enable OIDC').uncheck()
  await sso.getByLabel('Display name', { exact: true }).fill('Example identity provider')
  await sso.getByLabel('Issuer URL', { exact: true }).fill('https://identity.example.com')
  await sso.getByLabel('Client ID', { exact: true }).fill('browser-test-client')
  await sso.getByLabel('Client secret', { exact: true }).fill('disposable-browser-client-secret')
  await sso.getByLabel('Role claim', { exact: true }).fill('https://posternproxy.example.com/roles')
  while ((await sso.getByRole('button', { name: /^Remove mapping/ }).count()) > 0) {
    await sso.getByRole('button', { name: /^Remove mapping/ }).first().click()
  }
  await sso.getByRole('button', { name: 'Add role mapping', exact: true }).click()
  await sso.getByLabel('Claim value 1', { exact: true }).fill('PosternProxy.Viewer')
  await sso.getByLabel('Mapped role 1', { exact: true }).selectOption('viewer')
  await sso.getByRole('button', { name: 'Add role mapping', exact: true }).click()
  await sso.getByLabel('Claim value 2', { exact: true }).fill('PosternProxy.Admin')
  await sso.getByLabel('Mapped role 2', { exact: true }).selectOption('admin')
  await sso.getByRole('button', { name: 'Save SSO configuration', exact: true }).click()
  await expect(sso.getByRole('status')).toHaveText('SSO configuration saved.')
  await expect(sso.getByRole('status')).toBeInViewport()
  await expect(sso.getByLabel('Client secret', { exact: true })).toHaveValue('')
  await page.reload()
  await expect(sso.getByLabel('Display name', { exact: true })).toHaveValue('Example identity provider')
  await expect(sso.getByLabel('Claim value 1', { exact: true })).toHaveValue('PosternProxy.Viewer')
  await expect(sso.getByLabel('Mapped role 2', { exact: true })).toHaveValue('admin')
  await expect(sso.getByLabel('Client secret', { exact: true })).toHaveValue('')
  await expect(sso.getByLabel('Client secret', { exact: true })).toHaveAttribute('placeholder', 'Leave blank to keep the saved secret')
  const headers = await apiHeaders(context)
  const response = await context.request.get('/api/settings/oidc', { headers })
  expect(response.status()).toBe(200)
  const saved = (await response.json()) as {
    enabled: boolean
    client_secret_set: boolean
    client_secret?: string
    mappings: { claim_value: string; role: string }[]
  }
  expect(saved.enabled).toBe(false)
  expect(saved.client_secret_set).toBe(true)
  expect(saved.client_secret).toBeUndefined()
  expect(saved.mappings).toEqual([
    { claim_value: 'PosternProxy.Viewer', role: 'viewer' },
    { claim_value: 'PosternProxy.Admin', role: 'admin' },
  ])
})

test('a refused OIDC save shows its reason beside the save button', async ({ page }) => {
  await login(page)
  await page.goto('/settings')
  const sso = page.getByRole('region', { name: 'Single sign-on', exact: true })
  await sso.getByLabel('Enable OIDC').check()
  await sso.getByLabel('Issuer URL', { exact: true }).fill('https://identity.example.com')
  await sso.getByLabel('Client ID', { exact: true }).fill('browser-test-client')
  await sso.getByRole('button', { name: 'Save SSO configuration', exact: true }).click()
  await expect(sso.getByRole('alert')).toHaveText('configure a valid HTTPS controller_url before enabling OIDC')
  await expect(sso.getByRole('alert')).toBeInViewport()
})

test('an empty error response without status text still shows a message', async ({ page }) => {
  // HTTP/2 responses carry no status text; the test server speaks HTTP/1.1.
  await page.addInitScript(() => {
    Object.defineProperty(XMLHttpRequest.prototype, 'statusText', { get: () => '' })
  })
  await page.route('**/api/settings/oidc/mappings', (route) => route.fulfill({ status: 403, body: '' }))
  await login(page)
  await page.goto('/settings')
  const sso = page.getByRole('region', { name: 'Single sign-on', exact: true })
  await sso.getByLabel('Enable OIDC').uncheck()
  await sso.getByRole('button', { name: 'Save SSO configuration', exact: true }).click()
  await expect(sso.getByRole('alert')).toHaveText('Request failed with status code 403')
})

test('a failed SSO return shows its reason on a fresh page load', async ({ page }) => {
  await page.goto('/login?sso_error=denied')
  await expect(page.getByText('SSO access was denied. Contact your administrator.')).toBeVisible()
  await expect(page).toHaveURL(/sso_error=denied/)
})

test('login offers the configured SSO option alongside local password sign-in', async ({ page }) => {
  await page.route('**/api/auth/oidc/config', (route) =>
    route.fulfill({ json: { enabled: true, display_name: 'Example SSO' } })
  )
  await page.goto('/login')
  const sso = page.getByRole('link', { name: 'Sign in with Example SSO', exact: true })
  await expect(sso).toBeVisible()
  await expect(sso).toHaveAttribute('href', '/api/auth/oidc/login')
  await expect(page.getByLabel('Email', { exact: true })).toBeVisible()
  await expect(page.getByLabel('Password', { exact: true })).toBeVisible()
})

test('account security refreshes expired sessions but does not retry invalid MFA credentials', async ({ page }) => {
  await login(page)
  let statusRequests = 0
  let refreshRequests = 0
  let enrollmentRequests = 0
  page.on('request', (request) => {
    if (request.url().endsWith('/api/auth/refresh')) refreshRequests++
    if (request.url().endsWith('/api/account/mfa/enroll')) enrollmentRequests++
  })
  await page.route('**/api/account/mfa', async (route) => {
    if (route.request().method() !== 'GET') {
      await route.continue()
      return
    }
    statusRequests++
    if (statusRequests === 1) {
      await route.fulfill({ status: 401, json: { error: 'token is expired' } })
    } else {
      await route.continue()
    }
  })
  const refresh = page.waitForResponse(
    (response) => response.url().endsWith('/api/auth/refresh') && response.request().method() === 'POST'
  )
  await page.locator('header').getByRole('button').first().click()
  await page.getByRole('link', { name: 'Account security', exact: true }).click()
  expect((await refresh).status()).toBe(201)
  await expect(page.getByText('Authenticator not enabled', { exact: true })).toBeVisible()
  expect(statusRequests).toBe(2)
  expect(refreshRequests).toBe(1)
  await expect(page).toHaveURL(/\/account\/security$/)

  await page.getByLabel('Current password').fill('incorrect-current-password')
  await page.getByRole('button', { name: 'Enroll authenticator', exact: true }).click()
  await expect(page.getByRole('alert')).toHaveText('invalid or expired MFA credentials')
  expect(enrollmentRequests).toBe(1)
  expect(refreshRequests).toBe(1)
  await expect(page).toHaveURL(/\/account\/security$/)
})
