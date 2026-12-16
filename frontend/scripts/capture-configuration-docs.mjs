export async function captureConfigurationDocs({ page, open, capture, click, fill }) {
  await open('/servers')
  const remoteName = 'Example remote server'
  if ((await page.getByRole('row').filter({ hasText: remoteName }).count()) === 0) {
    await page.getByRole('button', { name: 'Add Server' }).click()
    await fill('prod-proxy-01', remoteName)
    await fill('203.0.113.10', '192.0.2.40')
    await page.getByRole('combobox').last().selectOption('manual')
    await click('Create enrollment')
    await page.getByRole('heading', { name: 'Agent enrollment', exact: true }).waitFor()
    await click('Close')
  }
  await capture('servers')
  await page.getByRole('link', { name: `Configure ${remoteName}`, exact: true }).click()
  await page.getByRole('region', { name: 'Agent maintenance', exact: true }).waitFor()
  await capture('server-configuration', { fullPage: true })

  await open('/system-pages')
  await page.getByLabel('502 Bad Gateway', { exact: true }).fill(
    '<!doctype html>\n<html lang="en">\n<head><title>Service unavailable</title></head>\n<body><h1>Please try again shortly</h1></body>\n</html>'
  )
  await page.getByLabel('503 Service Unavailable', { exact: true }).fill(
    '<!doctype html>\n<html lang="en">\n<head><title>Maintenance</title></head>\n<body><h1>We will be back shortly</h1></body>\n</html>'
  )
  await capture('system-pages', { fullPage: true })

  await open('/proxy-hosts')
  await page.getByRole('button', { name: 'Add Proxy Host' }).click()
  await fill('example.com', 'maintenance.example.com')
  await page.getByPlaceholder('example.com', { exact: true }).press('Enter')
  await fill('192.168.1.10', '192.0.2.10')
  await fill('80', '8080')
  await page.getByRole('button', { name: /^HTTP Only/ }).click()
  await click('Advanced Settings')
  await click('Errors')
  await page.getByRole('checkbox', { name: 'Return HTTP 503 when this host is disabled' }).check()
  await page.locator('textarea').first().fill(
    '<!doctype html>\n<html lang="en">\n<head><title>Service unavailable</title></head>\n<body><h1>Please try again shortly</h1></body>\n</html>'
  )
  await page.locator('textarea').last().fill(
    '<!doctype html>\n<html lang="en">\n<head><title>Application maintenance</title></head>\n<body><h1>This application will be back shortly</h1></body>\n</html>'
  )
  await capture('custom-error-pages')
  await click('Create')
  await page.getByRole('heading', { name: 'Add Proxy Host', exact: true }).waitFor({ state: 'hidden' })
  await page.getByRole('row').filter({ hasText: 'maintenance.example.com' }).getByRole('button', { name: 'Enabled', exact: true }).click()
  await page.getByRole('radio', { name: 'Return HTTP 503 Service Unavailable' }).check()
  await capture('disabled-host')
  await click('Cancel')

  await captureParkedDomainDocs({ page, open, capture, click, fill })
}

export async function captureParkedDomainDocs({ page, open, capture, click, fill }) {
  await open('/dead-hosts')
  await page.getByRole('button', { name: 'Park Domain', exact: false }).click()
  await fill('old-site.com', 'maintenance.example.com')
  await page.getByPlaceholder('old-site.com', { exact: true }).press('Enter')
  await page.getByRole('button', { name: '503 Unavailable', exact: false }).click()
  await capture('dead-host')
  await click('Cancel')
}
