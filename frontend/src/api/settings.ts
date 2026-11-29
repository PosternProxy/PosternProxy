import client from './client'

export async function getSettings(): Promise<Record<string, string>> {
  const { data } = await client.get<Record<string, string>>('/settings')
  return data
}

export interface EnvSetting {
  name: string
  value: string
  overridden: boolean
}

export interface SystemEnvironment {
  entries: EnvSetting[]
  data_dir: string
  version: string
}

/** Read-only, non-secret effective configuration for the Settings page. */
export async function getSystemEnvironment(): Promise<SystemEnvironment> {
  const { data } = await client.get<SystemEnvironment>('/system/environment')
  return data
}

export async function updateSettings(
  updates: Record<string, string>
): Promise<Record<string, string>> {
  const { data } = await client.put<Record<string, string>>('/settings', updates)
  return data
}
