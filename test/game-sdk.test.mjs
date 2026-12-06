import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { fingerprint, sanitizeCrash, scrub } from '../lib/gamesdk.mjs';

test('вектор подписи из docs/game-sdk.md (общий для Unity/Unreal)', () => {
  assert.equal(sign('00'.repeat(32), '11111111-2222-3333-4444-555555555555', '1767225600000', '{"ccu":42}'), '22327d75d3fec929934e98b8dd22645c3b1be4a23b303bfd34454651b65643db');
});

test('крэши: чистка личных данных и схлопывание по отпечатку', () => {
  const s = scrub('at C:\\Users\\georgy\\game\\x.cs:12 /home/ivan/x mail me a@b.ru from 10.1.2.3 token abcdefghijklmnopqrstuvwxyz0123456789');
  assert.ok(!/georgy|ivan|a@b\.ru|10\.1\.2\.3|abcdefghij/.test(s), s);
  const a = sanitizeCrash({ type: 'NullReferenceException', stack: 'at Player.Update () [0x0001a] in Player.cs:42\nat Loop:10' });
  const b = sanitizeCrash({ type: 'NullReferenceException', stack: 'at Player.Update () [0x0002f] in Player.cs:57\nat Loop:11' });
  assert.equal(fingerprint(a), fingerprint(b));
  assert.equal(sanitizeCrash({ type: 'X', platform: 'evil', engine: 'x', version: '1.0<script>' }).version, '1.0script');
});

test('игровой SDK: сервер по HMAC, клиент только крэши, лимиты, CORS, алерт', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-game-'));
  const key = 'test-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: key, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (r, o = {}) => fetch(app.origin + r, o);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  const { id } = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'cs2-eu', kind: 'game', target: '127.0.0.1', port: 27015, interval_seconds: 60 }) })).json();
  assert.equal((await (await call(`/api/game/${id}/keys`, { headers })).json()).configured, false);
  const keys = await (await call(`/api/game/${id}/keys`, { method: 'POST', headers })).json();
  assert.match(keys.server_key, /^[a-f\d]{64}$/); assert.match(keys.client_key, /^gc_[a-f\d]{32}$/);
  // Серверный ключ больше не показывается
  assert.ok(!JSON.stringify(await (await call(`/api/game/${id}/keys`, { headers })).json()).includes(keys.server_key));

  const stats = JSON.stringify({ ccu: 120, matchmaking: { queue: 8, wait_ms_p50: 20000, wait_ms_p95: 150000, matches_started: 3 }, regions: [{ region: 'eu-west', players: 90, ping_ms_p50: 30 }, { region: 'RU-Central', players: 30, ping_ms_p50: 45 }, { region: '<b>x', players: 1 }], playerIps: ['1.2.3.4'] });
  const post = (body, k = keys.server_key, ts = String(Date.now())) => call(`/api/game/${id}/stats`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(k, id, ts, body) } });
  // Клиентский ключ не подходит для статистики
  assert.equal((await post(stats, keys.client_key)).status, 401);
  assert.equal((await post(stats)).status, 202);
  const tel = await (await call(`/api/game/${id}/telemetry`, { headers })).json();
  assert.equal(tel.latest.ccu, 120);
  assert.deepEqual(tel.latest.regions.map(r => r.region), ['eu-west', 'ru-central']);
  assert.ok(!JSON.stringify(tel).includes('1.2.3.4'));

  // Крэш: публичный ключ, CORS для WebGL, без cookie
  const pre = await call(`/api/game/${id}/crash`, { method: 'OPTIONS' });
  assert.equal(pre.status, 204); assert.equal(pre.headers.get('access-control-allow-origin'), '*');
  const crash = () => call(`/api/game/${id}/crash`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-StackWatch-Client-Key': keys.client_key, Origin: 'https://game.example' }, body: JSON.stringify({ type: 'NullReferenceException', message: 'at /home/player/x', stack: 'at A.B () in A.cs:1', platform: 'webgl', version: '1.2.0', engine: 'unity' }) });
  assert.equal((await call(`/api/game/${id}/crash`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-StackWatch-Client-Key': 'gc_' + '0'.repeat(32) }, body: '{"type":"X"}' })).status, 401);
  const codes = []; for (let i = 0; i < 12; i++) codes.push((await crash()).status);
  assert.deepEqual([codes.filter(c => c === 202).length, codes.filter(c => c === 429).length], [10, 2]);
  const tel2 = await (await call(`/api/game/${id}/telemetry`, { headers })).json();
  assert.equal(tel2.crashes.length, 1); assert.equal(tel2.crashes[0].count, 10);
  assert.ok(!JSON.stringify(tel2.crashes).includes('/home/player'));
  // Алерт p95 ожидания матчмейкинга уже сработал (Telegram не настроен — проверяем дедупликацию)
  assert.deepEqual(app.game.evaluate(app.store.get(id), []), []);
});
