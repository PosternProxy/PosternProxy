import client from './client'

export interface WAFEvent {
  id: number
  server_id: number
  server_name: string
  proxy_host_id: number | null
  proxy_host: string
  domain: string
  path: string
  rule_id: string
  action: 'logged' | 'denied'
  observed_at: string
}

export interface WAFEventResponse {
  data: WAFEvent[]
  total: number
  page: number
  limit: number
}

export async function listWAFEvents(params: {
  server_id?: number
  proxy_host_id?: number
  page?: number
  limit?: number
}): Promise<WAFEventResponse> {
  const { data } = await client.get<WAFEventResponse>('/waf-events', { params })
  return data
}
