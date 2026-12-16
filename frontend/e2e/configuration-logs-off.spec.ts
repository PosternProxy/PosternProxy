import { expect, test, type Page } from '@playwright/test'
import { login } from './helpers'

const sentence =
  'Configuration applied, but this server cannot write its security and access logs, so new entries are not recorded. Check that Caddy can write to the log folder, then retry sync.'

// Answers the status poll with two applied servers; error belongs to server 2.
async function mockAppliedStates(page: Page, error: () => string): Promise<void> {
  await page.route('**/api/configuration', (route) => {
    const applied = {
      desired_revision: 4,
      applied_revision: 4,
      status: 'applied',
      updated_at: '2026-01-02 03:04:05',
    }
    return route.fulfill({
      json: [
        { ...applied, server_id: 1, error: '' },
        { ...applied, server_id: 2, error: error() },
      ],
    })
  })
}

test('an applied configuration with logs off stays visible until every log is on', async ({ page }) => {
  let error = sentence
  await mockAppliedStates(page, () => error)
  await login(page)

  const notice = page.getByRole('region', { name: 'Configuration status' })
  await expect(notice.getByText('Server 2: applied, but some logs are off', { exact: true })).toBeVisible()
  await expect(notice.getByText(sentence, { exact: true })).toBeVisible()
  await expect(notice.getByText(/^Server 1:/)).toHaveCount(0)
  const retry = notice.getByRole('button', { name: 'Retry sync', exact: true })
  await expect(retry).toHaveCount(1)
  await expect(retry).toBeEnabled()

  error = ''
  await expect(notice).toHaveCount(0)
})

test('an applied configuration with every log on shows no status', async ({ page }) => {
  await mockAppliedStates(page, () => '')
  const answered = page.waitForResponse('**/api/configuration')
  await login(page)
  await (await answered).finished()
  // The next poll starts only after the first answer has been handled.
  await page.waitForResponse('**/api/configuration')
  await expect(page.getByRole('region', { name: 'Configuration status' })).toHaveCount(0)
})
