import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { requiredRole } from '../lib/access.mjs';

const KEY = 'test-access-key-very-long';
async function setup(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-access-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: KEY, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = async key => {
    const r = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key }) });
    return { status: r.status, headers: r.ok ? { Cookie: r.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin } : null, body: await r.json() };
  };
  const admin = (await login(KEY)).headers;
  return { app, call, login, admin };
}

test('access: таблица прав — запрет по умолчанию', () => {
  assert.equal(requiredRole('GET', '/api/snapshot'), 'viewer');
  assert.equal(requiredRole('POST', '/api/incidents/abc/ack'), 'operator');
  assert.equal(requiredRole('DELETE', '/api/monitors/abc'), 'admin');
  assert.equal(requiredRole('GET', '/api/watchdog/key'), 'admin');
  assert.equal(requiredRole('GET', '/api/some/new/route'), 'admin', 'новый маршрут без правила — только admin');
});

test('access: роли viewer/operator/admin, токен хранится хешем, отзыв гасит сессии', async t => {
  const { app, call, login, admin } = await setup(t);
  const m = await (await call('/api/monitors', { method: 'POST', headers: admin, body: JSON.stringify({ name: 'web', kind: 'http', target: 'https://example.com/' }) })).json();

  const mk = async (role, extra = {}) => { const r = await call('/api/access/tokens', { method: 'POST', headers: admin, body: JSON.stringify({ name: role, role, ...extra }) }); assert.equal(r.status, 201); return r.json(); };
  const viewerTok = await mk('viewer'), opTok = await mk('operator');
  assert.match(viewerTok.token, /^sw_[a-f\d]{64}$/);
  assert.ok(!JSON.stringify(app.store.setting('access_tokens')).includes(viewerTok.token.slice(3)), 'в базе только хеш');
  const list = await (await call('/api/access/tokens', { headers: admin })).json();
  assert.equal(list.length, 2); assert.equal(list[0].hash, undefined);
  assert.equal((await call('/api/access/tokens', { method: 'POST', headers: admin, body: JSON.stringify({ role: 'root' }) })).status, 400);

  const viewer = await login(viewerTok.token);
  assert.equal(viewer.status, 200); assert.equal(viewer.body.role, 'viewer');
  const v = viewer.headers;
  assert.equal((await call('/api/session', { headers: v })).headers.get('content-type').includes('json'), true);
  assert.equal((await (await call('/api/session', { headers: v })).json()).role, 'viewer');
  assert.equal((await call('/api/snapshot', { headers: v })).status, 200);
  assert.equal((await call(`/api/monitors/${m.id}/detail`, { headers: v })).status, 200);
  // viewer ничего не меняет и не видит секретов
  assert.equal((await call(`/api/monitors/${m.id}/check`, { method: 'POST', headers: v })).status, 403);
  assert.equal((await call('/api/watchdog/key', { headers: v })).status, 403);
  assert.equal((await call('/api/gate/tokens', { headers: v })).status, 403);
  assert.equal((await call('/api/access/tokens', { headers: v })).status, 403);

  const op = (await login(opTok.token)).headers;
  assert.equal((await call(`/api/monitors/${m.id}/check`, { method: 'POST', headers: op })).status, 202);
  // operator: пауза и техработы — да, адрес и пороги — нет, удаление — нет
  assert.equal((await call(`/api/monitors/${m.id}`, { method: 'PUT', headers: op, body: JSON.stringify({ enabled: false }) })).status, 200);
  assert.equal(app.store.get(m.id).enabled, false);
  assert.equal((await call(`/api/monitors/${m.id}`, { method: 'PUT', headers: op, body: JSON.stringify({ target: 'http://169.254.169.254/' }) })).status, 403);
  assert.equal(app.store.get(m.id).target, 'https://example.com/');
  assert.equal((await call(`/api/monitors/${m.id}`, { method: 'DELETE', headers: op })).status, 403);
  assert.equal((await call('/api/monitors', { method: 'POST', headers: op, body: '{}' })).status, 403);

  // Bearer для скриптов: работает без cookie и без Origin, права те же
  const bearer = { Authorization: `Bearer ${opTok.token}`, 'Content-Type': 'application/json' };
  assert.equal((await call('/api/check', { method: 'POST', headers: bearer })).status, 202);
  assert.equal((await call(`/api/monitors/${m.id}`, { method: 'DELETE', headers: bearer })).status, 403);
  assert.equal((await call('/api/snapshot', { headers: { Authorization: `Bearer sw_${'0'.repeat(64)}` } })).status, 401);

  // Список сессий у админа: без cookie и хешей
  const ss = await (await call('/api/access/sessions', { headers: admin })).json();
  assert.equal(ss.length, 3); assert.equal(ss.filter(s => s.current).length, 1);
  assert.ok(!JSON.stringify(ss).includes(v.Cookie.slice(11)));

  // Отзыв токена → его сессии сразу 401, сам токен больше не входит
  const del = await (await call(`/api/access/tokens/${opTok.id}`, { method: 'DELETE', headers: admin })).json();
  assert.equal(del.sessions_revoked, 1);
  assert.equal((await call('/api/snapshot', { headers: op })).status, 401);
  assert.equal((await login(opTok.token)).status, 401);
  assert.equal((await call('/api/snapshot', { headers: bearer })).status, 401);

  // Отзыв конкретной сессии и «выйти везде, кроме этого»
  const vs = (await (await call('/api/access/sessions', { headers: admin })).json()).find(s => s.role === 'viewer');
  assert.equal((await call(`/api/access/sessions/${vs.sid}`, { method: 'DELETE', headers: admin })).status, 200);
  assert.equal((await call('/api/snapshot', { headers: v })).status, 401);
  const v2 = (await login(viewerTok.token)).headers;
  assert.equal((await (await call('/api/access/sessions/revoke-others', { method: 'POST', headers: admin })).json()).revoked, 1);
  assert.equal((await call('/api/snapshot', { headers: v2 })).status, 401);
  assert.equal((await call('/api/snapshot', { headers: admin })).status, 200, 'свою сессию админ не теряет');

  // logout отзывает cookie на сервере: повтор старой cookie — 401
  await call('/api/logout', { method: 'POST', headers: admin });
  assert.equal((await call('/api/snapshot', { headers: admin })).status, 401);
});

test('access: просроченный токен не входит', async t => {
  const { app, login, call, admin } = await setup(t);
  const r = await (await call('/api/access/tokens', { method: 'POST', headers: admin, body: JSON.stringify({ role: 'viewer', days: 1 }) })).json();
  const list = app.store.setting('access_tokens'); list[0].expires_at = Date.now() - 1; app.store.setSetting('access_tokens', list);
  assert.equal((await login(r.token)).status, 401);
});

test('интеграция ролей с новыми маршрутами: viewer читает снимки/телеметрию, но не журнал, аномалии, ключи SDK и аудит', async () => {
  const { requiredRole } = await import('../lib/access.mjs');
  const id = '11111111-2222-3333-4444-555555555555';
  assert.equal(requiredRole('GET', `/api/monitors/${id}/logs`), 'operator');
  assert.equal(requiredRole('GET', `/api/monitors/${id}/snapshots`), 'viewer');
  assert.equal(requiredRole('GET', `/api/game/${id}/telemetry`), 'viewer');
  assert.equal(requiredRole('GET', '/api/security/anomalies'), 'operator');
  assert.equal(requiredRole('POST', `/api/monitors/${id}/runbooks/restart-nginx`), 'operator');
  for (const [m, p] of [['GET', `/api/game/${id}/keys`], ['POST', `/api/game/${id}/keys`], ['GET', '/api/audit'], ['PUT', '/api/maintenance/windows'], ['POST', '/api/mtls/revoke'], ['PUT', `/api/monitors/${id}/mtls`]]) assert.equal(requiredRole(m, p), 'admin', `${m} ${p}`);
});
