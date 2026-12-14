import client from './client'
import type { MFAStatus, OIDCConfig, OIDCMapping, UserIdentity } from '@/types'

export async function mfaStatus(): Promise<MFAStatus> {
  return (await client.get<MFAStatus>('/account/mfa')).data
}
export async function enrollMfa(current_password: string) {
  return (await client.post<{secret: string; otpauth_uri: string}>('/account/mfa/enroll', { current_password })).data
}
export async function changeMfa(action: 'confirm' | 'recovery-codes' | 'disable', current_password: string, code: string) {
  const body = { current_password, code }
  const response = action === 'disable'
    ? await client.delete<{recovery_codes: string[]}>('/account/mfa', { data: body })
    : await client.post<{recovery_codes: string[]}>(`/account/mfa/${action}`, body)
  return response.data
}
export async function getOidc(): Promise<OIDCConfig> {
  return (await client.get<OIDCConfig>('/settings/oidc')).data
}
export async function saveOidc(config: OIDCConfig): Promise<OIDCConfig> {
  return (await client.put<OIDCConfig>('/settings/oidc', config)).data
}
export async function saveMappings(mappings: OIDCMapping[]) {
  await client.put('/settings/oidc/mappings', mappings)
}
export async function testOidc() { await client.post('/settings/oidc/test') }
export async function resetMfa(id: number) { await client.post(`/users/${id}/mfa/reset`) }
export async function identities(id: number): Promise<UserIdentity[]> {
  return (await client.get<UserIdentity[]>(`/users/${id}/identities`)).data
}
export async function linkIdentity(id: number, issuer: string, subject: string) {
  await client.post(`/users/${id}/identities`, { issuer, subject })
}
export async function unlinkIdentity(id: number, identityId: number) {
  await client.delete(`/users/${id}/identities/${identityId}`)
}
