import { expect, test, type Locator, type Page } from '@playwright/test'
import {
  chooseServer,
  createHost,
  defaultSettings,
  findHost,
  getSettings,
  hostPaths,
  openAccessLogs,
  putSettings,
  texts,
  type HostKind,
} from './access-log-fixtures'
import { apiHeaders, login } from './helpers'
import { forEachServer, type Target } from './servers'

// Each journey runs on two servers and starts a real agent.
test.describe.configure({ timeout: 180_000 })

const proxyTabs = [
  'details',
  'upstreams',
  'locations',
  'ssl',
  'health',
  'security',
  'errors',
  'headers',
  'advanced',
]

const formHeadings: Record<HostKind, string> = {
  proxy: 'Edit Proxy Host',
  redirection: 'Edit Redirect Rule',
  dead: 'Edit Parked Domain',
}

function tag(serverID: number) {
  return serverID === 1 ? 'local' : 'edge'
}

function tabButton(page: Page, tab: string): Locator {
  return page.getByRole('button', { name: new RegExp(`^${tab}$`, 'i') })
}

// The proxy form may place the setting in its basic view or on one of its
// advanced tabs; the contract fixes only its label.
async function revealProxyCheckbox(page: Page): Promise<Locator> {
  const box = page.getByRole('checkbox', { name: texts.checkbox })
  if (await box.isVisible()) return box
  const advanced = page.getByRole('button', { name: 'Advanced Settings' })
  if (await advanced.isVisible()) await advanced.click()
  for (const tab of proxyTabs) {
    if (await box.isVisible()) return box
    if (await tabButton(page, tab).isVisible()) await tabButton(page, tab).click()
  }
  await expect(box).toBeVisible()
  return box
}

async function shownOnAnyProxyTab(page: Page, box: Locator): Promise<boolean> {
  for (const tab of proxyTabs) {
    await tabButton(page, tab).click()
    if (await box.isVisible()) return true
  }
  return false
}

async function openEdit(page: Page, kind: HostKind, domain: string) {
  await page.goto(hostPaths[kind].list)
  await page
    .getByRole('row')
    .filter({ hasText: domain })
    .getByRole('button', { name: 'Edit', exact: true })
    .click()
  await expect(page.getByRole('heading', { name: formHeadings[kind] })).toBeVisible()
}

async function hostCheckbox(page: Page, kind: HostKind): Promise<Locator> {
  if (kind === 'proxy') return revealProxyCheckbox(page)
  const box = page.getByRole('checkbox', { name: texts.checkbox })
  await expect(box).toBeVisible()
  return box
}

async function save(page: Page) {
  await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
}

// Changes a field other than the access-log setting through the form.
const otherEdits: Record<
  HostKind,
  { change: (page: Page) => Promise<void>; changed: (host: Record<string, unknown>) => boolean }
> = {
  proxy: {
    change: (page) => page.getByPlaceholder('80').fill('9191'),
    changed: (host) => host.forward_port === 9191,
  },
  redirection: {
    change: (page) => page.getByPlaceholder('new-domain.com').fill('moved.access-logs.e2e.test'),
    changed: (host) => host.forward_domain_name === 'moved.access-logs.e2e.test',
  },
  dead: {
    change: async (page) => {
      await page.getByRole('combobox', { name: 'Certificate' }).selectOption('http_only')
    },
    changed: (host) => host.http_only === true,
  },
}

test('the host forms keep an access log when asked and keep it through other edits, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-host-setting-edge', async (target) => {
    await chooseServer(page, target.id)
    for (const kind of ['proxy', 'redirection', 'dead'] as const) {
      await test.step(kind, async () => {
        const domain = `setting-${kind}-${tag(target.id)}.access-logs.e2e.test`
        const created = await createHost(context, headers, kind, target.id, domain)
        expect(created.access_log_enabled).toBe(false)
        const stored = async () => (await findHost(context, headers, kind, target.id, domain))!

        await openEdit(page, kind, domain)
        const box = await hostCheckbox(page, kind)
        await expect(box).not.toBeChecked()
        await box.check()
        await save(page)
        await expect.poll(async () => (await stored()).access_log_enabled).toBe(true)

        await openEdit(page, kind, domain)
        await expect(await hostCheckbox(page, kind)).toBeChecked()

        await openEdit(page, kind, domain)
        await otherEdits[kind].change(page)
        await save(page)
        await expect
          .poll(async () => otherEdits[kind].changed((await stored()) as Record<string, unknown>))
          .toBe(true)
        expect((await stored()).access_log_enabled).toBe(true)
      })
    }
  })
})

test('the proxy form hides the access-log setting while TLS passthrough is on, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-passthrough-form-edge', async (target) => {
    await chooseServer(page, target.id)
    await page.goto('/proxy-hosts')
    await page.getByRole('button', { name: 'Add Proxy Host' }).click()
    await expect(page.getByRole('heading', { name: 'Add Proxy Host' })).toBeVisible()
    const box = await revealProxyCheckbox(page)
    await expect(box).toBeVisible()
    // Passthrough is an advanced setting; open the tabs if the basic view showed the box.
    const advanced = page.getByRole('button', { name: 'Advanced Settings' })
    if (await advanced.isVisible()) await advanced.click()

    await tabButton(page, 'security').click()
    const passthrough = page.getByRole('checkbox', { name: /TLS Passthrough/ })
    await passthrough.check()
    expect(await shownOnAnyProxyTab(page, box)).toBe(false)

    await tabButton(page, 'security').click()
    await passthrough.uncheck()
    expect(await shownOnAnyProxyTab(page, box)).toBe(true)
    await page.getByRole('button', { name: 'Cancel', exact: true }).click()
  })
})

async function openServerSettings(page: Page, target: Target) {
  await page.goto('/servers')
  await page
    .getByRole('row')
    .filter({ has: page.getByText(target.name, { exact: true }) })
    .getByRole('link', { name: `Configure ${target.name}`, exact: true })
    .click()
  const action = page.getByRole('button', { name: 'Access log settings' })
  await expect(action).toBeVisible()
  await action.click()
  await expect(page.getByLabel('Size limit (MB)')).toBeVisible()
}

test('access-log settings on the server page save valid values and refuse out-of-range ones, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-server-settings-edge', async (target) => {
    await putSettings(context, headers, target.id, defaultSettings)
    try {
      await openServerSettings(page, target)
      const size = page.getByLabel('Size limit (MB)')
      const age = page.getByLabel('Age limit (days)')
      const mask = page.getByLabel('Mask client addresses')
      await expect(size).toHaveValue('100')
      await expect(age).toHaveValue('7')
      await expect(mask).not.toBeChecked()
      await expect(page.getByText('10–10240 MB')).toBeVisible()
      await expect(page.getByText('1–90 days')).toBeVisible()

      await size.fill('250')
      await age.fill('14')
      await page.getByRole('button', { name: 'Save', exact: true }).click()
      await expect
        .poll(async () => {
          const saved = await getSettings(context, headers, target.id)
          return [saved.max_size_mb, saved.max_age_days, saved.mask_client_ip]
        })
        .toEqual([250, 14, false])

      await openServerSettings(page, target)
      await expect(page.getByLabel('Size limit (MB)')).toHaveValue('250')
      await expect(page.getByLabel('Age limit (days)')).toHaveValue('14')

      await page.getByLabel('Size limit (MB)').fill('5')
      await page.getByRole('button', { name: 'Save', exact: true }).click()
      await expect(page.getByText(/between 10 MB and 10240 MB/)).toBeVisible()
      expect((await getSettings(context, headers, target.id)).max_size_mb).toBe(250)

      await page.getByLabel('Size limit (MB)').fill('250')
      await page.getByLabel('Age limit (days)').fill('91')
      await page.getByRole('button', { name: 'Save', exact: true }).click()
      await expect(page.getByText(/between 1 and 90 days/)).toBeVisible()
      const unchanged = await getSettings(context, headers, target.id)
      expect([unchanged.max_size_mb, unchanged.max_age_days]).toEqual([250, 14])
    } finally {
      await putSettings(context, headers, target.id, defaultSettings)
    }
  })
})

test('masking is shown on the access-log and Security Events pages, on the controller and on an edge', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)
  await forEachServer(context, headers, 'access-logs-masking-edge', async (target) => {
    await putSettings(context, headers, target.id, defaultSettings)
    try {
      await openAccessLogs(page, `?server=${target.id}`)
      await expect(page.getByText(texts.full)).toBeVisible()
      await expect(page.getByText(texts.masked)).toHaveCount(0)
      await expect(page.getByText(texts.ageOut)).toHaveCount(0)

      await page.goto('/security-events')
      await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })
      await expect(page.getByText(texts.eventsFull)).toBeVisible()
      await expect(page.getByText(texts.eventsKeepFull)).toBeVisible()

      await openServerSettings(page, target)
      await page.getByLabel('Mask client addresses').check()
      await page.getByRole('button', { name: 'Save', exact: true }).click()
      await expect
        .poll(async () => (await getSettings(context, headers, target.id)).mask_client_ip)
        .toBe(true)

      await openAccessLogs(page, `?server=${target.id}`)
      await expect(page.getByText(texts.masked)).toBeVisible()
      await expect(page.getByText(texts.ageOut)).toBeVisible()
      await expect(page.getByText(texts.full)).toHaveCount(0)

      await page.goto('/security-events')
      await page.getByLabel('Server', { exact: true }).selectOption({ label: target.name })
      await expect(page.getByText(texts.eventsMasked)).toBeVisible()
      await expect(page.getByText(texts.eventsKeepFull)).toBeVisible()
    } finally {
      await putSettings(context, headers, target.id, defaultSettings)
    }
  })
})
