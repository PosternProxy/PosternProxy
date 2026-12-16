import { appendFile } from 'node:fs/promises'
import { expect, type BrowserContext, type Locator, type Page } from '@playwright/test'

export type HostKind = 'proxy' | 'redirection' | 'dead'

export const hostKinds: HostKind[] = ['proxy', 'redirection', 'dead']

// API collection, list page and access-log page parameter for each host kind.
export const hostPaths: Record<HostKind, { api: string; list: string; param: string }> = {
  proxy: { api: 'proxy-hosts', list: '/proxy-hosts', param: 'proxy_host' },
  redirection: { api: 'redirection-hosts', list: '/redirection-hosts', param: 'redirection_host' },
  dead: { api: 'dead-hosts', list: '/dead-hosts', param: 'dead_host' },
}

export type HostRecord = {
  id: number
  server_id: number
  domain_names: string[]
  access_log_enabled: boolean
  forward_port?: number
  forward_domain_name?: string
  http_only?: boolean
}

export type AccessLogRow = {
  time: string
  host: string
  method: string
  path: string
  status: number
  duration_ms: number
  bytes: number
  client_ip: string
}

export type AccessLogAnswer = {
  log_queue_stats?: { requests_refused: number; responses_dropped: number }
  state: string
  rows: AccessLogRow[]
  older?: string
  newer?: string
  server_id: number
  mask_client_ip: boolean
  logging_enabled?: boolean
}

export type AccessLogSettings = {
  server_id: number
  max_size_mb: number
  max_age_days: number
  mask_client_ip: boolean
}

type LineOptions = {
  method?: string
  status?: number
  reason?: string
  clientIP?: string
  secondsAgo?: number
  size?: number
}

// One line as the access sink of a server's Caddy writes it.
export function accessLine(host: string, uri: string, options: LineOptions = {}): string {
  return (
    JSON.stringify({
      level: 'info',
      ts: Date.now() / 1000 - (options.secondsAgo ?? 1),
      logger: 'http.log.access.posternproxy',
      msg: 'handled request',
      request: {
        client_ip: options.clientIP ?? '203.0.113.10',
        method: options.method ?? 'GET',
        host,
        uri,
      },
      duration: 0.0012,
      size: options.size ?? 9,
      status: options.status ?? 200,
      reason: options.reason,
    }) + '\n'
  )
}

export async function appendLines(file: string, lines: string[]) {
  await appendFile(file, lines.join(''))
}

const hostPayloads: Record<HostKind, Record<string, unknown>> = {
  proxy: { forward_scheme: 'http', forward_host: '127.0.0.1', forward_port: 8080 },
  redirection: {
    forward_scheme: 'https',
    forward_domain_name: 'destination.access-logs.e2e.test',
    forward_path: '',
    preserve_path: true,
    status_code: 301,
  },
  dead: { status_code: 404, http_only: true, custom_body: '' },
}

export async function listHosts(
  context: BrowserContext,
  headers: Record<string, string>,
  kind: HostKind,
  serverID: number
): Promise<HostRecord[]> {
  const response = await context.request.get(`/api/${hostPaths[kind].api}?server_id=${serverID}`, {
    headers,
  })
  if (!response.ok()) return []
  return (await response.json()) as HostRecord[]
}

export async function findHost(
  context: BrowserContext,
  headers: Record<string, string>,
  kind: HostKind,
  serverID: number,
  domain: string
): Promise<HostRecord | undefined> {
  return (await listHosts(context, headers, kind, serverID)).find((host) =>
    host.domain_names.includes(domain)
  )
}

// Creates a host on a server through the API. The controller's own server has
// no Caddy in this harness, so its hosts are saved with a failed apply (502).
export async function createHost(
  context: BrowserContext,
  headers: Record<string, string>,
  kind: HostKind,
  serverID: number,
  domain: string,
  extra: Record<string, unknown> = {}
): Promise<HostRecord> {
  const created = await context.request.post(`/api/${hostPaths[kind].api}`, {
    headers,
    data: { server_id: serverID, domain_names: [domain], ...hostPayloads[kind], ...extra },
  })
  expect([201, 502], await created.text()).toContain(created.status())
  const host = await findHost(context, headers, kind, serverID, domain)
  expect(host, `${kind} host ${domain} on server ${serverID}`).toBeDefined()
  return host!
}

export async function readLog(
  context: BrowserContext,
  headers: Record<string, string>,
  serverID: number,
  host: string,
  limit = 500
): Promise<AccessLogAnswer | undefined> {
  const response = await context.request.get(
    `/api/servers/${serverID}/access-logs?${new URLSearchParams({ host, limit: String(limit) })}`,
    { headers }
  )
  if (!response.ok()) return undefined
  return (await response.json()) as AccessLogAnswer
}

// Waits until the server's API returns at least count rows for host, so a page
// failure is about the page and not about seeding.
export async function waitForRows(
  context: BrowserContext,
  headers: Record<string, string>,
  serverID: number,
  host: string,
  count = 1
) {
  await expect
    .poll(async () => (await readLog(context, headers, serverID, host))?.rows.length ?? -1, {
      timeout: 20_000,
    })
    .toBeGreaterThanOrEqual(count)
}

export async function getSettings(
  context: BrowserContext,
  headers: Record<string, string>,
  serverID: number
): Promise<AccessLogSettings> {
  const response = await context.request.get(`/api/servers/${serverID}/access-log-settings`, {
    headers,
  })
  expect(response.status()).toBe(200)
  return (await response.json()) as AccessLogSettings
}

// Saving settings re-syncs the server; on the controller's own server that
// apply fails in this harness (502) after the values are stored.
export async function putSettings(
  context: BrowserContext,
  headers: Record<string, string>,
  serverID: number,
  settings: Omit<AccessLogSettings, 'server_id'>
) {
  const response = await context.request.put(`/api/servers/${serverID}/access-log-settings`, {
    headers,
    data: settings,
  })
  expect([200, 502]).toContain(response.status())
}

export const defaultSettings = { max_size_mb: 100, max_age_days: 7, mask_client_ip: false }

// Host lists follow the server chosen in the sidebar picker, which keeps its
// choice in local storage.
export async function chooseServer(page: Page, serverID: number) {
  await page.evaluate((id) => localStorage.setItem('selectedServerId', String(id)), serverID)
}

export async function openAccessLogs(page: Page, query: string) {
  await page.goto(`/access-logs${query}`)
  await expect(page.getByRole('heading', { name: 'Access Logs' })).toBeVisible()
}

export function rowFor(page: Page, text: string | RegExp): Locator {
  return page.getByRole('row').filter({ hasText: text })
}

// Data rows of the access-log table, in display order (header excluded).
export async function rowTexts(page: Page): Promise<string[]> {
  return (await page.getByRole('row').allInnerTexts()).slice(1)
}

export function notice(page: Page, text: string): Locator {
  return page.getByRole('status').filter({ hasText: text })
}

export const texts = {
  loading: 'Loading access log…',
  empty: 'No access-log rows in this view.',
  offline: 'This server is offline. Its access log can be read when its agent reconnects.',
  busy: 'This server is answering other access-log requests. Try again in a moment.',
  tooOld: "Update this server's agent to view access logs.",
  unavailable: 'This server did not answer in time.',
  failed: 'Failed to load the access log.',
  loggingOff: 'Access logging is off for this host. Rows written while it was on are still shown.',
  tailStopped: 'Live tail stopped after 10 minutes.',
  full: 'Client addresses: full',
  masked: 'Client addresses: masked',
  ageOut: 'Rows written before masking was turned on keep full addresses until they age out.',
  eventsFull: 'Access logs on this server: client addresses full',
  eventsMasked: 'Access logs on this server: client addresses masked',
  eventsKeepFull: 'Security events keep full client addresses.',
  checkbox: 'Keep an access log for this host',
}
