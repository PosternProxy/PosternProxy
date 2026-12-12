import client from './client'
import type { LoginResponse, MFAChallenge, User } from '@/types'

export async function login(email: string, password: string): Promise<LoginResponse | MFAChallenge> {
  const { data } = await client.post<LoginResponse | MFAChallenge>('/auth/login', { email, password })
  return data
}

export async function refresh(): Promise<{ access_token: string }> {
  const { data } = await client.post('/auth/refresh')
  return data
}

export async function logout(): Promise<void> {
  await client.post('/auth/logout')
}

export async function getMe(): Promise<User> {
  const { data } = await client.get<User>('/auth/me')
  return data
}

export async function verifyMfa(mfa_token: string, code: string, recovery: boolean): Promise<LoginResponse> {
 const { data } = await client.post<LoginResponse>('/auth/mfa/verify', { mfa_token, ...(recovery ? { recovery_code: code } : { code }) })
 return data
}
export async function oidcConfig(): Promise<{ enabled: boolean; display_name: string }> {
 const { data } = await client.get('/auth/oidc/config')
 return data
}
