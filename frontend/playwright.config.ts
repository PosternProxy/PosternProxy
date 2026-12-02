import { defineConfig, devices } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  // No retries: these tests share one controller database and create data with
  // fixed names without cleanup, so a retry re-runs against the leftover rows
  // and fails deterministically (duplicate matches). The production-build server
  // (see e2e/start-server.mjs) removes the dev-server compile stalls that were
  // the real flake source, so retries are both unsafe here and unnecessary.
  retries: 0,
  // Headroom over the 30s/5s defaults for slow CI first interactions.
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:18180',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
  },
  projects: [
    { name: 'chromium', testIgnore: ['**/https.spec.ts', '**/soak/**'], use: { ...devices['Desktop Chrome'] } },
    { name: 'chromium-https', testMatch: '**/https.spec.ts', use: {
      ...devices['Desktop Chrome'],
      baseURL: 'https://cert-upload.e2e.test:18184',
      ignoreHTTPSErrors: true,
      launchOptions: { args: ['--host-resolver-rules=MAP cert-upload.e2e.test 127.0.0.1, MAP attacker.test 127.0.0.1', '--no-proxy-server'] },
    } },
  ],
  webServer: {
    command: 'node e2e/start-server.mjs',
    url: 'http://127.0.0.1:18180',
    reuseExistingServer: false,
    timeout: 120_000,
    stdout: 'ignore',
    stderr: 'pipe',
  },
})
