import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign, sanitizeMetrics, resultFromMetrics } from '../lib/ingest.mjs';

async function setup(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-gate-'));
  const key = 'test-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: key, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  return { app, call, headers };
}
const FP = 'SHA256:7z7YliO3p3QYdnS8dc8+nCoovgAb/suXJpx3UP1VGS8';

test('gate: токен только на чтение, выдаётся один раз, хранится хешем, отзывается', async t => {
  const { app, call, headers } = await setup(t);
  // Без сессии выпустить токен нельзя
  assert.equal((await call('/api/gate/tokens', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: '{}' })).status, 401);
  const created = await call('/api/gate/tokens', { method: 'POST', headers, body: JSON.stringify({ name: 'Ноутбук‮' }) });
  assert.equal(created.status, 201);
  const { id, token, name } = await created.json();
  assert.match(token, /^gate_[a-f\d]{64}$/);
  assert.equal(name, 'Ноутбук', 'bidi-символы вычищены');
  // Сам токен не хранится и не отдаётся повторно
  const raw = JSON.stringify(app.store.setting('gate_tokens'));
  assert.ok(!raw.includes(token.slice(5)));
  const list = await (await call('/api/gate/tokens', { headers })).json();
  assert.equal(list.length, 1); assert.equal(list[0].hash, undefined); assert.equal(list[0].scope, 'gate:read');

  // Хост с push-агентом и данными для Gate
  const m = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'gentoo', kind: 'push', target: 'Gentoo', interval_seconds: 30 }) })).json();
  const body = JSON.stringify({ cpu: 12, ram: 40, disk: 60, platform: 'linux', gate: { ssh_fingerprint: FP, rdp: 'loopback' } });
  const ts = String(Date.now());
  assert.equal((await call(`/api/ingest/${m.id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(m.push_key, m.id, ts, body) } })).status, 202);

  const bearer = { Authorization: `Bearer ${token}` };
  const r = await call('/api/gate/hosts', { headers: bearer });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('access-control-allow-origin'), null, 'CORS не включён');
  const { hosts } = await r.json();
  assert.equal(hosts.length, 1);
  assert.deepEqual({ id: hosts[0].id, status: hosts[0].status, fp: hosts[0].ssh_fingerprint, desktop: hosts[0].desktop, cpu: hosts[0].cpu }, { id: m.id, status: 'up', fp: FP, desktop: true, cpu: 12 });
  // Ни push-ключа, ни адресов в ответе
  const text = JSON.stringify(hosts);
  assert.ok(!text.includes(m.push_key)); assert.ok(!text.includes('target'));

  // Токен Gate не даёт админского доступа
  assert.equal((await call('/api/snapshot', { headers: bearer })).status, 401);
  assert.equal((await call('/api/gate/tokens', { headers: bearer })).status, 401);
  // Неверный / чужой формат / cookie вместо токена — 401
  for (const h of [{ Authorization: `Bearer gate_${'0'.repeat(64)}` }, { Authorization: token }, { Cookie: headers.Cookie }]) assert.equal((await call('/api/gate/hosts', { headers: h })).status, 401);
  assert.equal((await call('/api/gate/hosts', { method: 'POST', headers: { ...bearer, Origin: app.origin } })).status, 405);

  // Отзыв — сразу 401
  assert.equal((await call(`/api/gate/tokens/${id}`, { method: 'DELETE', headers })).status, 200);
  assert.equal((await call('/api/gate/hosts', { headers: bearer })).status, 401);
});

test('gate: агентские данные чистятся, xrdp наружу — тревога', () => {
  const bad = sanitizeMetrics({ cpu: 1, ram: 1, disk: 1, platform: 'linux', gate: { ssh_fingerprint: 'MD5:aa<script>', rdp: 'everywhere' } });
  assert.equal(bad.gate, undefined);
  const exposed = sanitizeMetrics({ cpu: 1, ram: 1, disk: 1, platform: 'linux', gate: { ssh_fingerprint: FP, rdp: 'public' } });
  const res = resultFromMetrics({ cpu_warn: 90, ram_warn: 90, disk_warn: 90 }, exposed);
  assert.equal(res.status, 'degraded');
  assert.match(res.detail, /RDP \(3389\) открыт наружу/);
  // На Windows открытый RDP — норма (доступ через WireGuard), тревоги нет
  const win = sanitizeMetrics({ cpu: 1, ram: 1, disk: 1, platform: 'win32', gate: { rdp: 'public' } });
  assert.equal(resultFromMetrics({ cpu_warn: 90, ram_warn: 90, disk_warn: 90 }, win).status, 'up');
});
