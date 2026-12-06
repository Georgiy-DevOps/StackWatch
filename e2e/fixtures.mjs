// Общие фикстуры E2E.
// Главное: каждый тест падает, если на странице случилось нарушение CSP / Trusted Types
// или необработанное исключение. Это ловит регрессии вида «кто-то вернул innerHTML».
import { test as base, expect } from '@playwright/test';
import { sign } from '../lib/ingest.mjs';
import { ACCESS_KEY, ORIGIN } from './env.mjs';

export { expect };

const json = { 'Content-Type': 'application/json', Origin: ORIGIN };

export const test = base.extend({
  page: async ({ page }, use) => {
    const problems = [];
    // Скрипт инициализации внедряется через CDP и не подпадает под CSP страницы
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', e => {
        (window.__cspViolations ||= []).push(`${e.effectiveDirective} ${e.blockedURI || ''}`.trim());
      });
    });
    page.on('pageerror', e => problems.push(`pageerror: ${e.message}`));
    await use(page);
    const csp = await page.evaluate(() => window.__cspViolations ?? []).catch(() => []);
    expect([...problems, ...csp.map(v => `csp: ${v}`)], 'ошибки JS и нарушения CSP на странице').toEqual([]);
  }
});

// API-клиент с cookie-сессией: вход ключом или токеном sw_… Возвращает Playwright request-контекст.
export async function apiLogin(request, key = ACCESS_KEY) {
  const r = await request.post('/api/login', { headers: json, data: { key } });
  expect(r.status(), 'вход по API').toBe(200);
  return request;
}

export async function api(request, method, url, data) {
  const r = await request.fetch(url, { method, headers: json, ...(data === undefined ? {} : { data }) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok()) throw Error(`${method} ${url} → ${r.status()}: ${body.error ?? ''}`);
  return body;
}

// Уникальное имя: тесты делят один хаб, имена не должны пересекаться
export const uniq = prefix => `${prefix}-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

// Создать push-хост и сразу прислать от его имени подписанный пакет (как настоящий агент)
export async function pushHost(request, name, metrics = {}, extra = {}) {
  const m = await api(request, 'POST', '/api/monitors', { name, kind: 'push', interval_seconds: 30, failure_threshold: 1, warning_after_seconds: 0, ...extra });
  await pushMetrics(request, m.id, m.push_key, metrics);
  return m;
}

export async function pushMetrics(request, id, key, metrics = {}, ts = String(Date.now())) {
  const body = JSON.stringify({ cpu: 10, ram: 20, disk: 30, platform: 'linux',
    // Уникальный hostname: одинаковый склеил бы инциденты разных хостов в один (корреляция по хосту)
    hostname: `e2e-${id.slice(0, 8)}`, ...metrics });
  const r = await request.post(`/api/ingest/${id}`, {
    headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(key, id, ts, body) },
    data: body
  });
  expect(r.status(), 'приём пакета агента').toBe(202);
}

// Вход через форму Command Deck
export async function deckLogin(page, key = ACCESS_KEY) {
  await page.goto('/');
  await expect(page.locator('#login')).toBeVisible();
  await page.locator('#login-key').fill(key);
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('#login')).toBeHidden();
}
