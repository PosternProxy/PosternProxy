import client from './client'
import type { Server, TLSCertGrouping, TLSValidationMode } from '@/types'
import { createResourceClient } from './resourceClient'

export interface CreateServerInput {
  name: string
  hostname: string
  ssh_port: number
  ssh_user: string
  ssh_auth_method: 'password' | 'key'
  ssh_credentials: string
  deployment_type: 'systemd' | 'docker' | 'manual'
}

export type UpdateServerInput = Partial<CreateServerInput>

const api = createResourceClient<Server, CreateServerInput, UpdateServerInput>('/servers')

export const listServers = api.list
export const getServer = api.get
export const createServer = api.create
export const updateServer = api.update
export const deleteServer = api.delete

// Bespoke server-lifecycle endpoints — not part of the CRUD shape.
export async function getServerStatus(id: number): Promise<{ server_id: number; online: boolean }> {
  const { data } = await client.get(`/servers/${id}/status`)
  return data
}

export async function resyncServer(id: number): Promise<void> {
  await client.post(`/servers/${id}/resync`)
}

/** Toggles the server-wide HTTP/2 setting and re-syncs Caddy. Returns the updated server. */
export async function setServerHTTP2(id: number, enabled: boolean): Promise<Server> {
  const { data } = await client.put<Server>(`/servers/${id}/http2`, { enabled })
  return data
}

export interface TLSValidationUpdate {
  tls_validation_mode: TLSValidationMode
  validator_server_id: number | null
  tls_cert_grouping?: TLSCertGrouping
}

/** Updates a server's TLS validation mode (self or remote) and validator node. */
export async function setServerTLSValidation(
  id: number,
  update: TLSValidationUpdate,
): Promise<Server> {
  const { data } = await client.put<Server>(`/servers/${id}/tls-validation`, update)
  return data
}

/** Opens a native EventSource stream to /api/servers/{id}/provision-log */
export function openProvisionLog(id: number): EventSource {
  // EventSource doesn't send auth headers, so we need the access token in the URL
  // via a short-lived approach. For now use the standard URL — the provision-log
  // endpoint is admin-only and protected by the session cookie.
  return new EventSource(`/api/servers/${id}/provision-log`, { withCredentials: true })
}

export async function rotateAgentCredentials(id: number): Promise<{controller_url: string; agent_token: string; server_id: number; controller_ca?: string}> {
 const {data}=await client.post(`/servers/${id}/agent-credentials`); return data
}

/** Reports whether this controller is configured to provision remote servers. */
export async function getProvisioningCapability(): Promise<{ remote_provisioning: boolean; reason: string }> {
  const { data } = await client.get('/servers/capabilities')
  return data
}

export interface TrustedProxyConfig {
  server_id: number
  server_name: string
  is_local: boolean
  ranges: string[]
  source: string
  source_url: string
  as_of: string | null
  client_ip_header: string
}

export interface TrustedProxyUpdate {
  ranges: string[]
  client_ip_header: string
  source?: string
  source_url?: string
  as_of?: string
}

export interface TrustedProxyProvider {
  id: string
  name: string
  default_header: string
  snapshot_ranges: string[]
  snapshot_as_of: string
}

export interface TrustedProxyPreview {
  ranges: string[]
  client_ip_header: string
  as_of: string
}

/** Lists every server's trusted-proxy configuration. */
export async function listTrustedProxies(): Promise<TrustedProxyConfig[]> {
  const { data } = await client.get<TrustedProxyConfig[]>('/servers/trusted-proxies')
  return data
}

/** Updates a server's trusted-proxy ranges and client-IP header, then re-syncs Caddy. */
export async function setTrustedProxies(id: number, update: TrustedProxyUpdate): Promise<TrustedProxyConfig> {
  const { data } = await client.put<TrustedProxyConfig>(`/servers/${id}/trusted-proxies`, update)
  return data
}

/** Lists the built-in trusted-proxy provider presets. */
export async function getTrustedProxyProviders(): Promise<TrustedProxyProvider[]> {
  const { data } = await client.get<TrustedProxyProvider[]>('/servers/trusted-proxy-providers')
  return data
}

/** Fetches a provider's current ranges from its source as a preview (not saved). */
export async function refreshTrustedProxyProvider(provider: string): Promise<TrustedProxyPreview> {
  const { data } = await client.post<TrustedProxyPreview>(`/servers/trusted-proxy-providers/${provider}/refresh`)
  return data
}

/** Fetches an admin-supplied list URL (under SSRF controls) as a preview. */
export async function refreshTrustedProxyCustomURL(url: string): Promise<TrustedProxyPreview> {
  const { data } = await client.post<TrustedProxyPreview>('/servers/trusted-proxy-refresh-url', { url })
  return data
}
