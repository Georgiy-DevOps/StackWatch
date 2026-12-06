// Роли viewer / operator: интерфейс прячет лишнее, а сервер отказывает даже при обходе интерфейса.
import { test, expect, apiLogin, api, uniq, pushHost, deckLogin } from './fixtures.mjs';
import { ORIGIN } from './env.mjs';

const json = { 'Content-Type': 'application/json', Origin: ORIGIN };

async function issue(request, role) {
  return api(request, 'POST', '/api/access/tokens', { name: uniq(role), role, days: 1 });
}

test.describe('Роли', () => {
  test('viewer: только чтение, запрещённые действия режет сервер', async ({ page, browser }) => {
    const admin = await apiLogin((await browser.newContext({ baseURL: ORIGIN })).request);
    const name = uniq('ro');
    await pushHost(admin, name);
    const { token } = await issue(admin, 'viewer');
    await deckLogin(page, token);
    await expect(page.locator('#role-badge')).toHaveText('viewer');
    await expect(page.locator('.unit', { hasText: name })).toBeVisible();
    for (const id of ['#add-host', '#check-all', '#open-access', '#open-gate']) await expect(page.locator(id)).toBeHidden();
    // Обход интерфейса: прямые запросы с cookie viewer
    expect((await page.request.post('/api/check', { headers: json })).status()).toBe(403);
    expect((await page.request.post('/api/monitors', { headers: json, data: { name: 'x', kind: 'push' } })).status()).toBe(403);
    expect((await page.request.get('/api/access/tokens')).status()).toBe(403);
    expect((await page.request.get('/api/watchdog/key')).status()).toBe(403);
  });

  test('operator: проверка и ack разрешены, создание и правка хоста — нет', async ({ page, browser }) => {
    const admin = await apiLogin((await browser.newContext({ baseURL: ORIGIN })).request);
    const name = uniq('op');
    const m = await pushHost(admin, name, { services: [{ name: 'sshd', status: 'failed' }] });
    const { token } = await issue(admin, 'operator');
    await deckLogin(page, token);
    await expect(page.locator('#role-badge')).toHaveText('operator');
    await expect(page.locator('#check-all')).toBeVisible();
    await expect(page.locator('#add-host')).toBeHidden();
    await page.locator('#feed li', { hasText: name }).getByRole('button', { name: 'Принять' }).click();
    await expect(page.locator('#toasts')).toContainText('Инцидент принят');
    // Оператор может только паузу/техработы: смена имени или цели — 403
    expect((await page.request.put(`/api/monitors/${m.id}`, { headers: json, data: { name: 'pwned' } })).status()).toBe(403);
    expect((await page.request.post(`/api/monitors/${m.id}/push-key`, { headers: json })).status()).toBe(403);
    expect((await page.request.delete(`/api/monitors/${m.id}`, { headers: json })).status()).toBe(403);
    const snap = await api(admin, 'GET', '/api/snapshot');
    expect(snap.monitors.find(x => x.id === m.id).name).toBe(name);
  });

  test('отзыв токена сразу завершает его сессии', async ({ page, browser }) => {
    const admin = await apiLogin((await browser.newContext({ baseURL: ORIGIN })).request);
    const t = await issue(admin, 'viewer');
    await deckLogin(page, t.token);
    await expect(page.locator('#role-badge')).toHaveText('viewer');
    const revoked = await api(admin, 'DELETE', `/api/access/tokens/${t.id}`);
    expect(revoked.sessions_revoked).toBeGreaterThanOrEqual(1);
    await page.reload();
    await expect(page.locator('#login')).toBeVisible();
    // Отозванным токеном больше не войти
    await page.locator('#login-key').fill(t.token);
    await page.locator('#login-form button[type=submit]').click();
    await expect(page.locator('#login-error')).toContainText('Неверный ключ');
  });

  test('admin выпускает токен через окно «Доступ», токен показан один раз', async ({ page }) => {
    await deckLogin(page);
    await page.locator('#open-access').click();
    await expect(page.locator('#access')).toBeVisible();
    const who = uniq('duty');
    await page.locator('#access-name').fill(who);
    await page.locator('#access-role').selectOption('operator');
    await page.locator('#access-form button[type=submit]').click();
    await expect(page.locator('#access-token')).toHaveValue(/^sw_[a-f\d]{64}$/);
    await expect(page.locator('#access-tokens')).toContainText(who);
    // В списке токенов секрет не выводится
    await expect(page.locator('#access-tokens')).not.toContainText('sw_');
  });
});
