import type { Server } from 'node:http'

export function createCaddyAdmin(): {
  server: Server
  acceptedConfig(): unknown
  rejectNext(): void
  receivedDomains(): string[]
}
