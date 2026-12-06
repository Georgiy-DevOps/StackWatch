// Регрессии по итогам adversarial-ревью (декабрь 2026): каждый тест — найденный обход или DoS.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createApp } from '../server.mjs';

async function setup(t, extra = {}) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-review-'));
  const key = 'review-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: key, startEngine: false, ...extra });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = async k => call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: k }) });
  const cookie = async k => { const r = await login(k); assert.equal(r.status, 200); return { Cookie: r.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin }; };
  return { app, call, login, cookie, key };
}

test('вход: параллельные попытки не обходят лимит 5 в минуту (гонка проверки и инкремента)', async t => {
  const { app } = await setup(t);
  // Атакующий шлёт заголовки сразу, а тело — позже: все запросы проходят проверку счётчика до первого инкремента
  const u = new URL(app.origin), agent = new http.Agent({ keepAlive: false, maxSockets: 100 });
  const pending = Array.from({ length: 40 }, (_, i) => {
    const body = JSON.stringify({ key: `wrong-key-number-${i}-xxxxxxxx` });
    const req = http.request({ host: u.hostname, port: u.port, path: '/api/login', method: 'POST', agent, headers: { Host: u.host, Origin: app.origin, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } });
    req.flushHeaders();
    return { req, body, done: new Promise((resolve, reject) => { req.on('response', res => { res.resume(); resolve(res.statusCode); }); req.on('error', reject); }) };
  });
  await new Promise(r => setTimeout(r, 300));
  for (const p of pending) p.req.end(p.body);
  const statuses = await Promise.all(pending.map(p => p.done));
  agent.destroy();
  const wrong = statuses.filter(s => s === 401).length;
  assert.ok(wrong <= 5, `проверено ${wrong} неверных ключей за раз`);
  assert.ok(statuses.includes(429));
});

test('вход: лимит считается по /64 для IPv6 и по адресу для IPv4', async () => {
  const { loginLimitKey } = await import('../server.mjs');
  assert.equal(loginLimitKey('2001:db8:1:2:aaaa::1'), loginLimitKey('2001:db8:1:2:ffff:ffff:ffff:ffff'));
  assert.notEqual(loginLimitKey('2001:db8:1:2::1'), loginLimitKey('2001:db8:1:3::1'));
  assert.equal(loginLimitKey('::ffff:203.0.113.7'), '203.0.113.7');
  assert.equal(loginLimitKey('203.0.113.7'), '203.0.113.7');
  assert.equal(loginLimitKey('::1'), '0:0:0:0::/64');
});

test('сессия по персональному токену умирает вместе со сроком токена', async t => {
  const { app, call, cookie, key } = await setup(t);
  const admin = await cookie(key);
  const tok = await (await call('/api/access/tokens', { method: 'POST', headers: admin, body: JSON.stringify({ role: 'viewer', days: 1 }) })).json();
  const viewer = await cookie(tok.token);
  assert.equal((await call('/api/snapshot', { headers: viewer })).status, 200);
  // Токен истёк — открытая по нему сессия больше не действует (раньше жила ещё до 12 часов)
  const list = app.store.setting('access_tokens'); list[0].expires_at = Date.now() - 1; app.store.setSetting('access_tokens', list);
  assert.equal((await call('/api/snapshot', { headers: viewer })).status, 401);
  assert.equal((await call('/api/snapshot', { headers: admin })).status, 200);
});

test('журнал хоста (IP, имена пользователей) недоступен viewer', async t => {
  const { call, cookie, key } = await setup(t);
  const admin = await cookie(key);
  const { id } = await (await call('/api/monitors', { method: 'POST', headers: admin, body: JSON.stringify({ name: 'h', kind: 'push', target: 'x', interval_seconds: 30 }) })).json();
  const mk = async role => cookie((await (await call('/api/access/tokens', { method: 'POST', headers: admin, body: JSON.stringify({ role }) })).json()).token);
  assert.equal((await call(`/api/monitors/${id}/logs`, { headers: await mk('viewer') })).status, 403);
  assert.equal((await call(`/api/monitors/${id}/logs`, { headers: await mk('operator') })).status, 200);
});

test('крэши SDK: уникальные стеки не раздувают базу, всплеск считается по отчётам за окно', async t => {
  const { app } = await setup(t);
  const { GameTelemetry, MAX_FINGERPRINTS, OVERFLOW_FP } = await import('../lib/gamesdk.mjs');
  const game = new GameTelemetry(app.store, { crashAlert: 20 });
  const id = app.store.add({ name: 'g', kind: 'push', target: 'x', interval_seconds: 30, timeout_ms: 5000, cpu_warn: 90, ram_warn: 90, disk_warn: 90 });
  const { client_key } = game.issueKeys(id);
  let now = Date.now();
  // Разные IP, чтобы не упереться в лимит 10/мин на адрес; уникальный стек каждый раз
  for (let i = 0; i < MAX_FINGERPRINTS + 50; i++) game.crash(id, client_key, `198.51.100.${i % 250}|${i}`, Buffer.from(JSON.stringify({ type: 'E', stack: `at Frame${i}.Run()` })), now + i * 7000);
  const n = app.store.db.prepare('SELECT count(*) n FROM game_crashes WHERE monitor_id=?').get(id).n;
  assert.equal(n, MAX_FINGERPRINTS + 1);
  assert.equal(app.store.db.prepare('SELECT count FROM game_crashes WHERE monitor_id=? AND fingerprint=?').get(id, OVERFLOW_FP).count, 50);
  // Через сутки один повтор старого крэша — не «всплеск», хотя сумма count по отпечатку велика
  now += 86400000;
  const fresh = new GameTelemetry(app.store, { crashAlert: 20 });
  fresh.crash(id, client_key, '203.0.113.1', Buffer.from(JSON.stringify({ type: 'E', stack: 'at Frame1.Run()' })), now);
  app.store.db.prepare('UPDATE game_crashes SET count=500 WHERE monitor_id=?').run(id);
  assert.deepEqual(fresh.evaluate(app.store.get(id), [], now), []);
});

test('удаление хоста стирает его ключи SDK и пин mTLS; отзыв mTLS не «оживляет» старые сертификаты', async t => {
  const { app, call, cookie, key } = await setup(t);
  const admin = await cookie(key);
  const { id } = await (await call('/api/monitors', { method: 'POST', headers: admin, body: JSON.stringify({ name: 'h', kind: 'push', target: 'x', interval_seconds: 30 }) })).json();
  app.game.issueKeys(id); app.mtls.pin(id, 'AA'.repeat(32));
  assert.equal((await call(`/api/monitors/${id}`, { method: 'DELETE', headers: admin })).status, 200);
  assert.equal(app.game.keys()[id], undefined);
  assert.equal(app.mtls.pins()[id], undefined);
  const full = Array.from({ length: 10000 }, (_, i) => i.toString(16).padStart(64, '0').toUpperCase().match(/../g).join(':'));
  app.store.setSetting('mtls_revoked', full);
  assert.throws(() => app.mtls.revoke('BB'.repeat(32)), /переполнен/);
  assert.equal(app.mtls.revoked()[0], full[0]);
});
