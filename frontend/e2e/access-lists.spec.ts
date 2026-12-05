import { expect, test, type BrowserContext } from '@playwright/test'
import { apiHeaders, login } from './helpers'

type AccessList = {
  id: number
  name: string
  match_mode: string
  clients: { address: string }[]
  feeds: { kind: string; ref: string; directive: string; range_count: number; as_of: string }[]
}

async function findList(context: BrowserContext, headers: Record<string, string>, name: string) {
  const response = await context.request.get('/api/access-lists/', { headers })
  if (!response.ok()) return undefined
  const lists = (await response.json()) as AccessList[]
  return lists.find((list) => list.name === name)
}

test('connection-source mode and a provider snapshot persist', async ({ page, context }) => {
  await login(page)
  const headers = await apiHeaders(context)
  const name = 'e2e-peer-lock'

  await page.goto('/access-lists')
  await page.getByRole('button', { name: 'Add Access List' }).click()
  await page.getByLabel('Name').fill(name)
  await page.getByRole('radio', { name: 'Connection source' }).check()
  await page.getByLabel('Provider').selectOption('cloudflare')
  await page.getByRole('button', { name: 'Use snapshot' }).click()
  await expect(page.locator('div.font-medium', { hasText: 'Cloudflare' })).toBeVisible()
  await expect(page.getByText(/as of 2026-11-30/)).toBeVisible()

  await page.getByRole('checkbox', { name: 'I understand this allow list denies every other connection.' }).check()
  await page.getByRole('button', { name: 'Create', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Add Access List' })).toBeHidden()

  await expect.poll(async () => (await findList(context, headers, name))?.match_mode).toBe('peer')
  const saved = await findList(context, headers, name)
  expect(saved?.feeds).toHaveLength(1)
  expect(saved?.feeds[0]).toMatchObject({ kind: 'provider', ref: 'cloudflare', directive: 'allow' })
  expect(saved?.feeds[0].range_count).toBeGreaterThan(1)
  expect(saved?.clients ?? []).toHaveLength(0)

  await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByRole('radio', { name: 'Connection source' })).toBeChecked()
  await expect(page.locator('div.font-medium', { hasText: 'Cloudflare' })).toBeVisible()
  await expect(page.getByText(/as of 2026-11-30/)).toBeVisible()
})

test('a non-https feed URL is refused before save', async ({ page }) => {
  await login(page)
  await page.goto('/access-lists')
  await page.getByRole('button', { name: 'Add Access List' }).click()
  await page.getByLabel('List URL').fill('http://example.com/cidrs.txt')
  await page.getByRole('button', { name: 'Preview URL' }).click()
  await expect(page.getByText(/https/i)).toBeVisible()
  await expect(page.getByText('unsaved')).toHaveCount(0)
})
