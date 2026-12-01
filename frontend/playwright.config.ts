import { defineConfig, devices } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  // CI runners are resource-constrained; retry transient flakes (a slow first
  // paint, a momentary stall) rather than failing the whole run. A test that
  // only passes on retry is reported as flaky, not green, so real breakage still
  // shows.
  retries: process.env.CI ? 2 : 0,
  // Headroom over the 30s/5s defaults for slow CI first interactions.
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:18180',
    // Keep a trace on the retry so a persistent failure is debuggable in CI
    // without storing network bodies on the happy path.
    trace: 'on-first-retry',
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
