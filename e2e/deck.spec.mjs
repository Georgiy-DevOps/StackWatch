// Command Deck: вход, хосты, ack, техработы, выход. Плюс проверки защиты от XSS через данные.
import { test, expect, apiLogin, api, uniq, pushHost, pushMetrics, deckLogin } from './fixtures.mjs';

test.describe('Command Deck', () => {
  test('неверный ключ показывает ошибку, верный открывает панель', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#login')).toBeVisible();
    await page.locator('#login-key').fill('wrong-key-wrong-key');
    await page.locator('#login-form button[type=submit]').click();
    await expect(page.locator('#login-error')).toContainText('Неверный ключ');
    await page.locator('#login-key').fill('');
    await deckLogin(page);
    await expect(page.locator('#logout')).toBeVisible();
    // Admin видит админские кнопки, бейдж роли скрыт
    await expect(page.locator('#add-host')).toBeVisible();
    await expect(page.locator('#open-access')).toBeVisible();
    await expect(page.locator('#role-badge')).toBeHidden();
  });

  test('cookie сессии: HttpOnly, SameSite=Strict, строгая CSP на главной', async ({ page, context }) => {
    const res = await page.goto('/');
    const csp = res.headers()['content-security-policy'];
    expect(csp).toContain("require-trusted-types-for 'script'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain('unsafe-inline');
    expect(res.headers()['x-frame-options']).toBe('DENY');
    await deckLogin(page);
    const cookie = (await context.cookies()).find(c => c.name === 'pw_session');
    expect(cookie?.httpOnly).toBe(true);
    expect(cookie?.sameSite).toBe('Strict');
    // JS страницы не может прочитать сессию
    expect(await page.evaluate(() => document.cookie)).not.toContain('pw_session');
  });

  test('добавление push-хоста: ключ показан один раз и стирается при закрытии', async ({ page }) => {
    const name = uniq('push');
    await deckLogin(page);
    await page.locator('#add-host').click();
    await expect(page.locator('#add')).toBeVisible();
    await page.locator('#add-form [name=name]').fill(name);
    await page.locator('#add-form [name=environment]').selectOption('staging');
    await page.locator('#add-submit').click();
    await expect(page.locator('#key')).toBeVisible();
    await expect(page.locator('#key-value')).toHaveValue(/^[a-f\d]{64}$/);
    await expect(page.locator('#key-linux')).toContainText('install/linux.sh');
    await page.locator('#key [data-close=key]').first().click();
    await expect(page.locator('#key')).toBeHidden();
    // Ключ не остаётся в DOM после закрытия
    await expect(page.locator('#key-value')).toHaveValue('');
    const card = page.locator('.unit', { hasText: name });
    await expect(card).toBeVisible();
    // Фильтр по окружению
    await page.locator('.filters [data-filter=staging]').click();
    await expect(card).toBeVisible();
    await page.locator('.filters [data-filter=prod]').click();
    await expect(card).toBeHidden();
    await page.locator('.filters [data-filter=all]').click();
  });

  test('добавление HTTP-проверки и валидация обязательного URL', async ({ page }) => {
    const name = uniq('http');
    await deckLogin(page);
    await page.locator('#add-host').click();
    await page.locator('#add-form label', { hasText: 'HTTP' }).first().click();
    await page.locator('#add-form [name=name]').fill(name);
    // Схема не http(s) — сервер отклоняет, форма показывает ошибку и остаётся открытой
    await page.locator('#add-form [name=target]').fill('file:///etc/passwd');
    await page.locator('#add-submit').click();
    await expect(page.locator('#add-error')).not.toBeEmpty();
    await expect(page.locator('#add')).toBeVisible();
    await page.locator('#add-form [name=target]').fill('https://example.com/health');
    await page.locator('#add-submit').click();
    await expect(page.locator('#add')).toBeHidden();
    await expect(page.locator('.unit', { hasText: name })).toBeVisible();
  });

  test('имя хоста с HTML выводится текстом, скрипт не исполняется', async ({ page }) => {
    const payload = `<img src=x onerror="window.__xss=1">${uniq('xss')}`;
    const request = await apiLogin(page.request);
    const m = await pushHost(request, payload, { services: [{ name: '<svg onload=window.__xss=2>', status: 'Stopped' }] });
    await page.goto('/');
    const card = page.locator(`.unit[data-id="${m.id}"]`);
    // Имя обрезается до 40 символов, но остаётся текстом с угловыми скобками
    await expect(card.locator('.unit-id strong')).toContainText('<img src=x onerror=');
    await expect(page.locator('#unit-grid img')).toHaveCount(0);
    await expect(page.locator('#unit-grid svg[onload]')).toHaveCount(0);
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  });

  test('инцидент push-агента появляется в ленте и принимается (ack)', async ({ page }) => {
    const name = uniq('ack');
    const request = await apiLogin(page.request);
    // Остановленная служба → degraded; warning_after_seconds=0 → инцидент сразу
    await pushHost(request, name, { services: [{ name: 'nginx', status: 'failed' }] });
    await page.goto('/');
    const item = page.locator('#feed li', { hasText: name });
    await expect(item).toBeVisible();
    await expect(page.locator('.unit', { hasText: name })).toHaveClass(/degraded/);
    await item.getByRole('button', { name: 'Принять' }).click();
    await expect(page.locator('#toasts')).toContainText('Инцидент принят');
    await expect(item.locator('.acked')).toHaveText('принят');
    const snap = await api(request, 'GET', '/api/snapshot');
    expect(snap.incidents.find(i => i.name === name)?.acknowledged).toBeTruthy();
  });

  test('восстановление агента закрывает инцидент', async ({ page }) => {
    const name = uniq('recover');
    const request = await apiLogin(page.request);
    const m = await pushHost(request, name, { services: [{ name: 'nginx', status: 'failed' }] }, { recovery_threshold: 1 });
    // Следующий пакет не раньше чем через 5 с после предыдущего (защита от флуда) — берём ts из будущего в пределах окна
    await pushMetrics(request, m.id, m.push_key, { services: [{ name: 'nginx', status: 'active' }] }, String(Date.now() + 6000));
    await page.goto('/');
    await expect(page.locator('.unit', { hasText: name })).toHaveClass(/\bup\b/);
    await expect(page.locator('#feed li', { hasText: name })).toContainText('восстановлен');
  });

  test('окно техработ из окна хоста', async ({ page }) => {
    const name = uniq('maint');
    const request = await apiLogin(page.request);
    const m = await pushHost(request, name);
    await page.goto('/');
    await page.locator('.unit', { hasText: name }).locator('.unit-head').click();
    await expect(page.locator('#detail')).toBeVisible();
    await page.locator('#detail-actions button', { hasText: 'Техработы' }).click();
    await expect(page.locator('#maint')).toBeVisible();
    await page.locator('#maint-form label', { hasText: 'Разово' }).click();
    // Время в часовом поясе браузера: datetime-local без зоны
    const local = await page.evaluate(() => { const f = d => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); const now = new Date(); return [f(new Date(now.getTime() - 60000)), f(new Date(now.getTime() + 3600000))]; });
    await page.locator('#maint-form [name=start_at]').fill(local[0]);
    await page.locator('#maint-form [name=end_at]').fill(local[1]);
    await page.locator('#maint-form button[type=submit]').click();
    await expect(page.locator('#maint')).toBeHidden();
    await expect(page.locator('#toasts')).toContainText('Техработы сохранены');
    const snap = await api(request, 'GET', '/api/snapshot');
    const saved = snap.monitors.find(x => x.id === m.id);
    expect(saved.maintenance.mode).toBe('once');
    expect(saved.status).toBe('maintenance');
    await page.locator('#detail [data-close=detail]').click();
    await expect(page.locator('.unit', { hasText: name })).toHaveClass(/maintenance/);
  });

  test('выход отзывает сессию на сервере', async ({ page, context }) => {
    await deckLogin(page);
    const cookie = (await context.cookies()).find(c => c.name === 'pw_session');
    await page.locator('#logout').click();
    await expect(page.locator('#login')).toBeVisible();
    // Старая cookie больше не работает: сессия удалена на сервере, а не только в браузере
    const r = await page.request.get('/api/snapshot', { headers: { Cookie: `pw_session=${cookie.value}` } });
    expect(r.status()).toBe(401);
  });
});
