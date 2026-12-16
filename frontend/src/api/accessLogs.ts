import client from './client'

export type AccessLogState = 'ok' | 'offline' | 'busy' | 'agent_too_old' | 'unavailable'

/** The host types with an access log. Stream and passthrough hosts have none. */
export type AccessLogHostKind = 'proxy_host' | 'redirection_host' | 'dead_host'

export interface AccessLogRow {
  time: string
  host: string
  method: string
  path: string
  status: number
  reason?: 'Upstream'
  duration_ms: number
  bytes: number
  client_ip: string
}

export interface AccessLogView {
  state: AccessLogState
  rows: AccessLogRow[] | null
  older?: string
  newer?: string
  server_id: number
  logging_enabled?: boolean
  mask_client_ip: boolean
  log_queue_stats?: { requests_refused: number; responses_dropped: number }
}

export interface AccessLogQuery {
  host?: string
  before?: string
  after?: string
  limit?: number
}

export interface AccessLogSettings {
  server_id: number
  max_size_mb: number
  max_age_days: number
  mask_client_ip: boolean
}

const hostPaths: Record<AccessLogHostKind, string> = {
  proxy_host: '/proxy-hosts',
  redirection_host: '/redirection-hosts',
  dead_host: '/dead-hosts',
}

export async function getServerAccessLog(
  serverID: number,
  params: AccessLogQuery
): Promise<AccessLogView> {
  const { data } = await client.get<AccessLogView>(`/servers/${serverID}/access-logs`, { params })
  return data
}

export async function getHostAccessLog(
  kind: AccessLogHostKind,
  hostID: number,
  params: AccessLogQuery
): Promise<AccessLogView> {
  const { data } = await client.get<AccessLogView>(`${hostPaths[kind]}/${hostID}/access-logs`, {
    params,
  })
  return data
}

export async function getAccessLogSettings(serverID: number): Promise<AccessLogSettings> {
  const { data } = await client.get<AccessLogSettings>(`/servers/${serverID}/access-log-settings`)
  return data
}

export async function setAccessLogSettings(
  serverID: number,
  settings: Omit<AccessLogSettings, 'server_id'>
): Promise<AccessLogSettings> {
  const { data } = await client.put<AccessLogSettings>(
    `/servers/${serverID}/access-log-settings`,
    settings
  )
  return data
}
