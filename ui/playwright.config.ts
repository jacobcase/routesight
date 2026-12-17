import { defineConfig, devices } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: process.env.ROUTESIGHT_UI_URL || 'http://127.0.0.1:18080',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: process.env.ROUTESIGHT_UI_URL
    ? undefined
    : {
        command: '../go/bin/routesight-ui --demo --listen 127.0.0.1:18080',
        url: 'http://127.0.0.1:18080/api/v1/session',
        reuseExistingServer: !process.env.CI,
        timeout: 30_000,
      },
})
