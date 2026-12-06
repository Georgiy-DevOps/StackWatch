// Публичная статус-страница: выключена по умолчанию, наружу только allowlist под публичным именем.
import { test, expect, apiLogin, api, uniq, pushHost } from './fixtures.mjs';

test.describe('Статус-страница', () => {
  test('настройка из Command Deck и публикация без внутренних имён', async ({ page, browser }) => {
    const request = await apiLogin(page.request);
    const secretName = uniq('internal-db-10-0-0-5');
    const hiddenName = uniq('not-on-page');
    await pushHost(request, secretName);
    await pushHost(request, hiddenName);
    // Перед тестом страница выключена → 404 без подсказок
    await api(request, 'PUT', '/api/status-page', { enabled: false, items: [] });
    expect((await page.request.get('/status.json')).status()).toBe(404);

    // Сессия уже есть (вход по API в том же контексте)
    await page.goto('/');
    await page.locator('#open-status').click();
    await expect(page.locator('#status-cfg')).toBeVisible();
    const form = page.locator('#status-form');
    await form.locator('[name=enabled]').check();
    await form.locator('[name=title]').fill('Статус E2E');
    const row = page.locator('#status-rows tr', { hasText: secretName });
    await row.locator('[name=on]').check();
    // Без публичного названия сервер отказывает: внутреннее имя по умолчанию наружу не уходит
    await form.locator('button[type=submit]').click();
    await expect(page.locator('#toasts')).toContainText('публичное название');
    await row.locator('[name=label]').fill('EU #1 · Survival');
    await row.locator('[name=group]').fill('Европа');
    await form.locator('button[type=submit]').click();
    await expect(page.locator('#status-cfg')).toBeHidden();
    await expect(page.locator('#sp-link')).toBeVisible();

    // Аноним в отдельном контексте (без cookie)
    const anon = await browser.newContext();
    const pub = await anon.newPage();
    const errors = []; pub.on('pageerror', e => errors.push(e.message));
    const res = await pub.goto(`${new URL(page.url()).origin}/status`);
    expect(res.headers()['content-security-policy']).toContain("require-trusted-types-for 'script'");
    await expect(pub.locator('#title')).toHaveText('Статус E2E');
    await expect(pub.locator('#services')).toContainText('EU #1 · Survival');
    await expect(pub.locator('#services')).toContainText('Европа');
    const html = await pub.content();
    expect(html).not.toContain(secretName);
    expect(html).not.toContain(hiddenName);
    const data = await (await anon.request.get(`${new URL(page.url()).origin}/status.json`)).text();
    expect(data).not.toContain(secretName);
    expect(data).not.toContain('hostname');
    expect(errors).toEqual([]);
    // Аноним не получает API панели
    expect((await anon.request.get(`${new URL(page.url()).origin}/api/snapshot`)).status()).toBe(401);
    await anon.close();
    await api(request, 'PUT', '/api/status-page', { enabled: false, items: [] });
  });
});
