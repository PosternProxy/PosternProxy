import type { APIResponse, BrowserContext } from '@playwright/test'
import { apiHeaders } from '../helpers'

const refreshes = new WeakMap<BrowserContext, number>()
const queues = new WeakMap<BrowserContext, Promise<unknown>>()

export function observerRefreshes(context: BrowserContext) {
  return refreshes.get(context) ?? 0
}

// The observation context owns a separate session so refresh cannot race the SPA.
// Requests are serialized so concurrent callers cannot race its token rotation.
export function observerRequest(
  context: BrowserContext,
  headers: Record<string, string>,
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  data?: unknown,
): Promise<APIResponse> {
  async function send() {
    let response = await context.request.fetch(path, { method, headers, data })
    if (response.status() === 401) {
      await response.dispose()
      Object.assign(headers, await apiHeaders(context))
      refreshes.set(context, observerRefreshes(context) + 1)
      response = await context.request.fetch(path, { method, headers, data })
    }
    return response
  }
  const result = (queues.get(context) ?? Promise.resolve()).then(send, send)
  queues.set(context, result.catch(() => undefined))
  return result
}

export async function observerJSON<T>(
  context: BrowserContext,
  headers: Record<string, string>,
  method: 'GET' | 'POST' | 'PUT',
  path: string,
  data?: unknown,
): Promise<T> {
  const response = await observerRequest(context, headers, method, path, data)
  try {
    if (!response.ok()) throw new Error(`${method} ${path} returned ${response.status()}`)
    return await response.json() as T
  } finally { await response.dispose() }
}
