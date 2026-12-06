// E2E-тесты интерфейса (Command Deck, классика, статус-страница) на Playwright.
// Playwright — только dev-зависимость: в образ и рантайм хаба он не попадает.
import { defineConfig, devices } from '@playwright/test';
import { ORIGIN } from './e2e/env.mjs';

export default defineConfig({
  testDir: 'e2e',
  testMatch: '*.spec.mjs',
  // Один хаб и одна база на все тесты: последовательный запуск проще и стабильнее
  workers: 1,
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  timeout: 30000,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: ORIGIN,
    // Трейсы только при повторе упавшего теста: экономит CPU в CI
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    locale: 'ru-RU',
    timezoneId: 'Europe/Moscow'
  },
  projects: [{
    name: 'chromium',
    use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 },
      // Локально можно указать уже установленный Chromium (PW_CHROMIUM_PATH), в CI ставится свой
      ...(process.env.PW_CHROMIUM_PATH ? { launchOptions: { executablePath: process.env.PW_CHROMIUM_PATH } } : {}) }
  }],
  webServer: {
    command: 'node e2e/serve.mjs',
    url: `${ORIGIN}/api/session`,
    reuseExistingServer: !process.env.CI,
    timeout: 30000,
    stdout: 'pipe'
  }
});
