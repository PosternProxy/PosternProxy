import type { BrowserContext } from '@playwright/test'
import { apiHeaders } from '../helpers'

// The observation context owns a separate session so refresh cannot race the SPA.
export async function observerRequest(
  context: BrowserContext,
  headers: Record<string, string>,
  method: 'GET' | 'DELETE',
  path: string,
) {
  let response = await context.request.fetch(path, { method, headers })
  if (response.status() === 401) {
    await response.dispose()
    Object.assign(headers, await apiHeaders(context))
    response = await context.request.fetch(path, { method, headers })
  }
  return response
}
