// Классический интерфейс (/classic): вход, добавление, карточка, экранирование, удаление.
// Здесь вывод идёт через innerHTML + esc(), поэтому XSS-проверка особенно важна.
import { test, expect, apiLogin, uniq, pushHost } from './fixtures.mjs';
import { ACCESS_KEY } from './env.mjs';

async function classicLogin(page) {
  await page.goto('/classic');
  await expect(page.locator('#login-dialog')).toBeVisible();
  await page.locator('#access-key').fill(ACCESS_KEY);
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('#login-dialog')).toBeHidden();
}

test.describe('Классический интерфейс', () => {
  test('вход, добавление TCP-проверки, карточка и удаление', async ({ page }) => {
    const name = uniq('classic-tcp');
    await classicLogin(page);
    await page.locator('[data-add]').first().click();
    await expect(page.locator('#monitor-dialog')).toBeVisible();
    await page.locator('#monitor-form [name=name]').fill(name);
    await page.locator('#kind').selectOption('tcp');
    await page.locator('#monitor-form [name=target]').fill('127.0.0.1');
    await page.locator('#monitor-form [name=port]').fill('9');
    await page.locator('#save-monitor').click();
    await expect(page.locator('#monitor-dialog')).toBeHidden();
    await expect(page.locator('#server-list')).toContainText(name);
    // Поиск
    await page.locator('#search').fill(name);
    await expect(page.locator('#server-list')).toContainText(name);
    await page.locator('#search').fill('');
    // Карточка и удаление через подтверждение
    await page.locator(`#server-list [data-detail]`, { hasText: name }).first().click();
    await expect(page.locator('#detail-dialog')).toBeVisible();
    await page.locator('#detail-dialog [data-delete]').click();
    await expect(page.locator('#confirm-dialog')).toBeVisible();
    await page.locator('#confirm-delete').click();
    await expect(page.locator('#server-list')).not.toContainText(name);
  });

  test('push-хост: ключ показан и инструкция установки на месте', async ({ page }) => {
    const name = uniq('classic-push');
    await classicLogin(page);
    await page.locator('[data-add]').first().click();
    await page.locator('#monitor-form [name=name]').fill(name);
    await page.locator('#kind').selectOption('push');
    await page.locator('#save-monitor').click();
    await expect(page.locator('#key-dialog')).toBeVisible();
    await expect(page.locator('#push-key')).toHaveValue(/^[a-f\d]{64}$/);
    await expect(page.locator('#install-linux')).toContainText('--proto');
  });

  test('HTML в имени и деталях экранируется', async ({ page }) => {
    const request = await apiLogin(page.request);
    const name = `<img src=x onerror="window.__xss=1">${uniq('cx')}`;
    await pushHost(request, name, { services: [{ name: '<script>window.__xss=2</script>', status: 'failed' }] });
    await page.goto('/classic');
    await expect(page.locator('#server-list')).toContainText(name);
    await page.locator('#server-list [data-detail]', { hasText: name }).first().click();
    await expect(page.locator('#detail-dialog')).toContainText('<script>');
    await expect(page.locator('main img, #detail-dialog img')).toHaveCount(0);
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  });
});
