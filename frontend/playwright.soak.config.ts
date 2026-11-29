import { defineConfig, devices } from '@playwright/test'
import base from './playwright.config'

const seconds = Number(process.env.POSTERNPROXY_SOAK_SECONDS ?? '1800')
const webServer = base.webServer
if (!webServer || Array.isArray(webServer)) throw new Error('Expected one disposable browser harness')
if (!Number.isInteger(seconds) || seconds < 180 || seconds > 86400) {
  throw new Error('POSTERNPROXY_SOAK_SECONDS must be an integer from 180 to 86400')
}

export default defineConfig({
  ...base,
  webServer: { ...webServer, env: { ...webServer.env, POSTERNPROXY_E2E_SOAK: '1' } },
  testDir: './e2e/soak',
  testMatch: 'control-plane.spec.ts',
  outputDir: './soak-results',
  timeout: (seconds + 180) * 1000,
  expect: { timeout: 15_000 },
  use: {
    ...base.use,
    actionTimeout: 15_000,
    navigationTimeout: 15_000,
    extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.30' },
  },
  projects: [{ name: 'control-plane-soak', use: { ...devices['Desktop Chrome'] } }],
})
