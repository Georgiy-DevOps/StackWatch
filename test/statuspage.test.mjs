import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';

const KEY = 'test-access-key-very-long';
async function setup(t, extra = {}) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-status-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: KEY, startEngine: false, ...extra });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: KEY }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  return { app, call, headers };
}

test('status: выключена по умолчанию — 404, без утечки внутренних данных', async t => {
  const { app, call, headers } = await setup(t);
  assert.equal((await call('/status.json')).status, 404);
  assert.equal((await call('/status')).status, 404);
  const secret = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'db-internal-10.0.0.5', kind: 'tcp', target: '10.0.0.5', port: 5432 }) })).json();
  const game = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'rust-eu-node7', kind: 'game', target: '203.0.113.10', port: 28015 }) })).json();
  // Публичное имя обязательно, несуществующий хост — ошибка
  assert.equal((await call('/api/status-page', { method: 'PUT', headers, body: JSON.stringify({ enabled: true, items: [{ monitor_id: game.id }] }) })).status, 400);
  assert.equal((await call('/api/status-page', { method: 'PUT', headers, body: JSON.stringify({ enabled: true, items: [{ monitor_id: '00000000-0000-0000-0000-000000000000', label: 'x' }] }) })).status, 400);
  // Без сессии настройки не меняются
  assert.equal((await call('/api/status-page', { method: 'PUT', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: '{}' })).status, 401);

  // Игровой сервер с онлайном
  const now = Date.now();
  app.store.record(app.store.get(game.id), { healthy: true, status: 'up', latency: 30, detail: 'Rust EU node7 de_dust 10.0.0.9 internal', metrics: { game: { players: 42, max_players: 100, map: 'Procedural Map', name: 'Internal name' } } }, now);
  const saved = await call('/api/status-page', { method: 'PUT', headers, body: JSON.stringify({ enabled: true, title: 'Наши сервера', announcement: 'Вайп в четверг', items: [{ monitor_id: game.id, label: 'EU #1', group: 'Европа', show_players: true }] }) });
  assert.equal(saved.status, 200);

  const r = await call('/status.json');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('access-control-allow-origin'), '*');
  assert.match(r.headers.get('cache-control'), /public/);
  assert.equal(r.headers.get('set-cookie'), null);
  const data = await r.json();
  assert.equal(data.title, 'Наши сервера');
  assert.equal(data.services.length, 1);
  assert.deepEqual({ label: data.services[0].label, status: data.services[0].status, players: data.services[0].players, group: data.services[0].group }, { label: 'EU #1', status: 'operational', players: { online: 42, max: 100 }, group: 'Европа' });
  // Ни внутренних имён, ни адресов, ни id хостов, ни текста ошибок
  const text = JSON.stringify(data);
  for (const leak of ['rust-eu-node7', '203.0.113.10', '28015', game.id, 'db-internal', '10.0.0', 'Internal name', 'Procedural', secret.id]) assert.ok(!text.includes(leak), `утечка: ${leak}`);

  // Страница под строгой CSP, POST запрещён
  const page = await call('/status');
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /require-trusted-types-for/);
  assert.equal((await call('/status.json', { method: 'POST' })).status, 405);
});

test('status: на STATUS_HOST доступна только статус-страница', async t => {
  const { app, call, headers } = await setup(t, { statusHost: 'status.example.test' });
  const m = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'web', kind: 'http', target: 'https://example.com/' }) })).json();
  await call('/api/status-page', { method: 'PUT', headers, body: JSON.stringify({ enabled: true, items: [{ monitor_id: m.id, label: 'Сайт' }] }) });
  const onStatus = (route, extra = {}) => new Promise((resolve, reject) => {
    // fetch не даёт подменить Host — используем http.request
    import('node:http').then(({ request }) => {
      const u = new URL(app.origin);
      const req = request({ host: u.hostname, port: u.port, path: route, method: extra.method ?? 'GET', headers: { Host: 'status.example.test', ...(extra.headers ?? {}) } }, res => { let b = ''; res.on('data', c => b += c); res.on('end', () => resolve({ status: res.statusCode, body: b })); });
      req.on('error', reject); req.end();
    });
  });
  assert.equal((await onStatus('/')).status, 200, 'корень STATUS_HOST — статус-страница');
  assert.equal((await onStatus('/status.json')).status, 200);
  // Админка, API, вход, агенты — 404 на публичном имени, даже с cookie
  for (const route of ['/classic', '/api/snapshot', '/api/session', '/next/app.js', '/agent.mjs', '/healthz', '/api/gate/hosts']) assert.equal((await onStatus(route, { headers: { Cookie: headers.Cookie } })).status, 404, route);
  assert.equal((await onStatus('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' } })).status, 404);
  // Чужой Host по-прежнему 403
  assert.equal(await new Promise(resolve => import('node:http').then(({ request }) => { const u = new URL(app.origin); request({ host: u.hostname, port: u.port, path: '/status.json', headers: { Host: 'evil.test' } }, res => { res.resume(); resolve(res.statusCode); }).end(); })), 403);
});
