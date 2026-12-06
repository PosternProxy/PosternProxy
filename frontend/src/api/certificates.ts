import client from './client'
import type { ACMEEnvironment, Certificate, ManagedCertificate } from '@/types'
import { createResourceClient } from './resourceClient'

// Certificates have no JSON create/update path — they are uploaded via the
// bespoke multipart endpoint below. The factory still supplies list/get/delete.
const api = createResourceClient<Certificate, never>('/certificates')

export const listCertificates = api.list
export const getCertificate = api.get
export const deleteCertificate = api.delete

export async function uploadCustomCertificate(
  name: string,
  domainNames: string[],
  certFile: File,
  keyFile: File
): Promise<Certificate> {
  const form = new FormData()
  form.append('name', name)
  form.append('domain_names', JSON.stringify(domainNames))
  form.append('cert_file', certFile)
  form.append('key_file', keyFile)
  const { data } = await client.post<Certificate>('/certificates/upload', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

/** Lists controller-orchestrated certificates for remote-validation servers. */
export async function listManagedCertificates(serverId?: number): Promise<ManagedCertificate[]> {
  const params = serverId ? { server_id: serverId } : undefined
  const { data } = await client.get<ManagedCertificate[]>('/certificates/managed', { params })
  return data
}

/** Triggers an immediate issuance/renewal pass for managed certificates. */
export async function syncManagedCertificates(
  serverId?: number,
): Promise<{ certificates: ManagedCertificate[]; warning?: string }> {
  const payload = serverId ? { server_id: serverId } : {}
  const { data } = await client.post<{ certificates: ManagedCertificate[]; warning?: string }>(
    '/certificates/managed/sync',
    payload,
  )
  return data
}

/** Reports the controller's active ACME directory and staging/production mode. */
export async function getManagedACMEEnvironment(): Promise<ACMEEnvironment> {
  const { data } = await client.get<ACMEEnvironment>('/certificates/managed/environment')
  return data
}

/** Forces an immediate BYO-CSR re-issuance attempt for one managed certificate. */
export async function reissueManagedCertificate(
  id: number,
): Promise<{ certificate: ManagedCertificate; warning?: string }> {
  const { data } = await client.post<{ certificate: ManagedCertificate; warning?: string }>(
    `/certificates/managed/${id}/reissue`,
  )
  return data
}
