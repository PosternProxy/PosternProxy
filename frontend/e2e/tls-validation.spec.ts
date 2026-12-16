import { expect, test } from '@playwright/test'
import { apiHeaders, login } from './helpers'

test('configures remote TLS validation mode with validator picker and enforces rules', async ({
  page,
  context,
}) => {
  await login(page)
  const headers = await apiHeaders(context)

  const createRemote = async (name: string, hostname: string) => {
    const resp = await context.request.post('/api/servers', {
      headers,
      data: {
        name,
        hostname,
        ssh_port: 22,
        ssh_user: 'root',
        ssh_auth_method: 'password',
        ssh_credentials: '',
        deployment_type: 'manual',
      },
    })
    expect(resp.status()).toBe(201)
    return (await resp.json()) as { id: number; name: string }
  }

  const edge = await createRemote('edge-validator-e2e', '203.0.113.10')
  const internal = await createRemote('internal-serving-e2e', '10.20.30.40')

  try {
    await page.goto('/servers')
    const internalRow = page.locator('tr', { hasText: internal.name })
    await expect(internalRow).toBeVisible()
    await expect(internalRow).toContainText('Self')

    await internalRow.getByRole('link', { name: `Configure ${internal.name}`, exact: true }).click()
    await page.getByRole('button', { name: 'TLS Validation', exact: true }).click()
    await expect(page.getByText(`TLS Validation — ${internal.name}`)).toBeVisible()

    await page.getByRole('button', { name: /Remote Validator/i }).click()
    await expect(
      page.getByText('The selected validator must be the public DNS target for these hostnames'),
    ).toBeVisible()

    await page.locator('#tls-validator-select').selectOption(String(edge.id))
    await page.getByRole('button', { name: /Per Host \(shared SAN\)/i }).click()
    await page.getByRole('button', { name: 'Save Validation Mode', exact: true }).click()

    await expect(page.getByRole('region', { name: 'TLS validation', exact: true })).toContainText(`Remote → ${edge.name} · SAN`)

    // Reloading preserves the persisted mode, validator selection, and SAN grouping.
    await page.reload()
    await expect(page.getByRole('region', { name: 'TLS validation', exact: true })).toContainText(`Remote → ${edge.name} · SAN`)

    // Verify managed ACME environment endpoint and Managed Certificates UI (badge + multi-SAN chips + Reissue button).
    const envResp = await context.request.get('/api/certificates/managed/environment', { headers })
    expect(envResp.status()).toBe(200)
    const envBody = (await envResp.json()) as { environment: string; directory_url: string }
    expect(['production', 'staging', 'custom']).toContain(envBody.environment)

    const hostResp = await context.request.post('/api/proxy-hosts', {
      headers,
      data: {
        server_id: internal.id,
        domain_names: ['managed-e2e.example.com', 'www-e2e.example.com'],
        forward_scheme: 'http',
        forward_host: '10.20.30.50',
        forward_port: 8080,
        ssl_forced: true,
      },
    })
    expect([201, 502]).toContain(hostResp.status())
    const syncResp = await context.request.post('/api/certificates/managed/sync', {
      headers,
      data: { server_id: internal.id },
    })
    expect(syncResp.status()).toBe(200)

    await page.goto('/certificates')
    await expect(page.getByText('Managed Certificates (Remote Validation)')).toBeVisible()
    const managedRow = page.locator('tr', { hasText: 'managed-e2e.example.com' })
    await expect(managedRow).toBeVisible()
    await expect(managedRow).toContainText('www-e2e.example.com')
    await expect(managedRow).toContainText('offline')
    const reissueBtn = managedRow.getByRole('button', { name: 'Reissue', exact: true })
    await expect(reissueBtn).toBeVisible()
    await reissueBtn.click()
    await expect(page.getByText(/unreachable/i).first()).toBeVisible()

    // Clean up proxy host before reverting validation mode.
    const hostsList = (await (
      await context.request.get(`/api/proxy-hosts?server_id=${internal.id}`, { headers })
    ).json()) as { id: number }[]
    for (const h of hostsList) {
      await context.request.delete(`/api/proxy-hosts/${h.id}`, { headers })
    }

    // API rejects self-reference and validator chains.
    const selfRef = await context.request.put(`/api/servers/${internal.id}/tls-validation`, {
      headers,
      data: { tls_validation_mode: 'remote', validator_server_id: internal.id },
    })
    expect(selfRef.status()).toBe(400)

    const chain = await context.request.put(`/api/servers/${edge.id}/tls-validation`, {
      headers,
      data: { tls_validation_mode: 'remote', validator_server_id: 1 },
    })
    expect(chain.status()).toBe(400)

    // Revert back to Self so test servers can be deleted cleanly.
    const revert = await context.request.put(`/api/servers/${internal.id}/tls-validation`, {
      headers,
      data: { tls_validation_mode: 'self', validator_server_id: null },
    })
    expect(revert.status()).toBe(200)
  } finally {
    await context.request.put(`/api/servers/${internal.id}/tls-validation`, {
      headers,
      data: { tls_validation_mode: 'self', validator_server_id: null },
    })
    await context.request.delete(`/api/servers/${internal.id}`, { headers })
    await context.request.delete(`/api/servers/${edge.id}`, { headers })
  }
})
