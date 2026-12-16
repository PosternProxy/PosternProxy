import client from './client'

export type SecurityEventCategory =
  | 'access_list'
  | 'rate_limit'
  | 'waf'
  | 'sign_in'
  | 'agent_connection'
  | 'certificate'

export type SecurityEventOutcome =
  | 'denied'
  | 'failed'
  | 'succeeded'
  | 'connected'
  | 'disconnected'
  | 'logged'

export interface SecurityEvent {
  id: number
  server_id: number
  server_name: string
  proxy_host_id: number | null
  proxy_host: string
  observed_at: string
  category: SecurityEventCategory
  outcome: SecurityEventOutcome
  domain: string
  path: string
  client_ip: string
  reason: string
  detail: string
  count: number
}

export interface SecurityEventPage {
  events: SecurityEvent[]
  next_cursor: string
}

export interface SecurityEventQuery {
  server_id?: number
  proxy_host_id?: number
  category?: SecurityEventCategory
  outcome?: SecurityEventOutcome
  since?: string
  until?: string
  cursor?: string
  limit?: number
}

export async function listSecurityEvents(params: SecurityEventQuery): Promise<SecurityEventPage> {
  const { data } = await client.get<SecurityEventPage>('/security-events', { params })
  return data
}
