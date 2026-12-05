import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createApp } from '../server.mjs';
import { Engine } from '../lib/engine.mjs';
import { sign, sanitizeMetrics, resultFromMetrics } from '../lib/ingest.mjs';

const wait = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, timeout = 8000) { const end = Date.now() + timeout; while (Date.now() < end) { if (await fn()) return; await wait(50); } throw Error('Timed out'); }

async function setup(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-push-'));
  const key = 'test-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: key, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  return { app, call, headers };
}
const push = (call, id, key, body, ts = String(Date.now()), signature) => call(`/api/ingest/${id}`, {
  method: 'POST', body,
  headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': signature ?? sign(key, id, ts, body) }
});

test('push ingest: per-host key, signature, replay and skew protection, key never leaks', async t => {
  const { app, call, headers } = await setup(t);
  const created = await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'win11-build', kind: 'push', target: 'Windows 11', interval_seconds: 30 }) });
  assert.equal(created.status, 201);
  const { id, push_key } = await created.json();
  assert.match(push_key, /^[a-f\d]{64}$/);
  // Ключ не попадает в snapshot
  const snapshot = await (await call('/api/snapshot', { headers })).json();
  assert.ok(!JSON.stringify(snapshot).includes(push_key));
  assert.equal(snapshot.monitors[0].has_push_key, true);

  const body = JSON.stringify({ cpu: 10, ram: 20, disk: 30, platform: 'win32', services: [{ name: 'Spooler', status: 'Stopped' }], evil: '<script>' });
  const ts = String(Date.now());
  // Неверная подпись, чужой id и запрос без подписи — 401 одинаково
  assert.equal((await push(call, id, push_key, body, ts, 'a'.repeat(64))).status, 401);
  assert.equal((await push(call, '00000000-0000-0000-0000-000000000000', push_key, body, ts)).status, 401);
  assert.equal((await call(`/api/ingest/${id}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body })).status, 401);
  // Старый timestamp (за окном ±60 с)
  assert.equal((await push(call, id, push_key, body, String(Date.now() - 120000))).status, 401);
  // Подменённое тело при валидной подписи от другого тела
  assert.equal((await push(call, id, push_key, body.replace('10', '99'), ts, sign(push_key, id, ts, body))).status, 401);
  // Корректный пакет
  const ok = await push(call, id, push_key, body, ts);
  assert.equal(ok.status, 202);
  assert.equal((await ok.json()).interval_seconds, 30);
  // Повтор того же пакета — отклонён
  assert.equal((await push(call, id, push_key, body, ts)).status, 409);
  const state = app.store.state(id);
  const result = JSON.parse(state.result);
  assert.equal(result.status, 'degraded');
  assert.match(result.detail, /Spooler/);
  assert.equal(result.metrics.evil, undefined, 'неизвестные поля отброшены');

  // Ротация ключа: старый ключ сразу перестаёт работать
  const rotated = await (await call(`/api/monitors/${id}/push-key`, { method: 'POST', headers })).json();
  assert.notEqual(rotated.push_key, push_key);
  const ts2 = String(Date.now() + 6000);
  assert.equal((await push(call, id, push_key, body, ts2)).status, 401);
  assert.equal((await push(call, id, rotated.push_key, body, ts2)).status, 202);
  // Ротация требует сессии и Origin
  assert.equal((await call(`/api/monitors/${id}/push-key`, { method: 'POST' })).status, 403);
  // Редактирование формы не меняет и не раскрывает ключ
  assert.equal((await call(`/api/monitors/${id}`, { method: 'PUT', headers, body: JSON.stringify({ name: 'renamed', push_key: 'f'.repeat(64) }) })).status, 200);
  assert.equal(app.store.get(id).push_key, rotated.push_key);
});

test('silent push agent opens a down incident; the next packet recovers it', async t => {
  const { app, call, headers } = await setup(t);
  const { id, push_key } = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'ubuntu-hub', kind: 'push', interval_seconds: 10, failure_threshold: 1, recovery_threshold: 1 }) })).json();
  const engine = new Engine(app.store);
  const m = app.store.get(id);
  // Агент молчит дольше 3 интервалов
  engine.watchPush(m, m.created_at + 60000);
  assert.equal(app.store.state(id).status, 'down');
  assert.equal(app.store.snapshot().incidents.filter(i => !i.ended_at).length, 1);
  const body = JSON.stringify({ cpu: 1, ram: 1, disk: 1 });
  assert.equal((await push(call, id, push_key, body)).status, 202);
  assert.equal(app.store.state(id).status, 'up');
  assert.equal(app.store.snapshot().incidents.filter(i => !i.ended_at).length, 0);
});

test('metrics sanitizer rejects garbage and caps sizes', () => {
  assert.throws(() => sanitizeMetrics({ cpu: 'x', ram: 1, disk: 1 }));
  assert.throws(() => sanitizeMetrics([]));
  const m = sanitizeMetrics({ cpu: 1, ram: 2, disk: 3, hostname: 'a\u0000b'.repeat(200), disks: Array.from({ length: 100 }, (_, i) => ({ mount: `/d${i}`, used: 50 })), failed_units: ['nginx.service'] });
  assert.equal(m.disks.length, 32);
  assert.ok(m.hostname.length <= 253 && !m.hostname.includes('\u0000'));
  const r = resultFromMetrics({ cpu_warn: 90, ram_warn: 90, disk_warn: 90 }, m);
  assert.equal(r.status, 'degraded'); assert.match(r.detail, /nginx/);
});

test('real agent in push mode delivers signed metrics end to end', async t => {
  const { app, call, headers } = await setup(t);
  const { id, push_key } = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'local', kind: 'push', interval_seconds: 10 }) })).json();
  const child = spawn(process.execPath, ['agent.mjs'], {
    cwd: path.dirname(fileURLToPath(new URL('../agent.mjs', import.meta.url))),
    env: { ...process.env, STACKWATCH_URL: app.origin, MONITOR_ID: id, PUSH_KEY: push_key, PUSH_INTERVAL: '10' },
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true
  });
  t.after(async () => { child.kill(); await new Promise(r => child.exitCode === null ? child.once('exit', r) : r()); });
  await until(() => app.store.state(id).last_push);
  const result = JSON.parse(app.store.state(id).result);
  assert.ok(result.healthy);
  assert.equal(result.metrics.platform, process.platform);
  for (const k of ['cpu', 'ram', 'disk']) assert.ok(result.metrics[k] >= 0 && result.metrics[k] <= 100);
});

test('security telemetry: sanitized input, first packet becomes baseline, new ports and admins raise a warning', async t => {
  // Санитизация: мусорные IP, порты и поля отбрасываются
  const dirty = sanitizeMetrics({ cpu: 1, ram: 1, disk: 1, security: { auth_failed: 5, failed_ips: ['203.0.113.7', '<script>', '999.1.1.1', '2001:db8::1'], listen_ports: [22, 22, 70000, -1, 'x', 443], admins: ['root', 'bad\u0000name'], firewall: 'maybe', defender: 'on', extra: 'drop' } });
  assert.deepEqual(dirty.security.failed_ips, ['203.0.113.7', '2001:db8::1']);
  assert.deepEqual(dirty.security.listen_ports, [22, 443]);
  assert.deepEqual(dirty.security.admins, ['badname', 'root']);
  assert.equal(dirty.security.firewall, 'unknown');
  assert.equal(dirty.security.extra, undefined);

  const { call, headers } = await setup(t);
  const { id, push_key } = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'ubuntu-hub', kind: 'push', interval_seconds: 30 }) })).json();
  const body = sec => JSON.stringify({ cpu: 10, ram: 20, disk: 30, platform: 'linux', security: { listen_ports: [22, 443], admins: ['ubuntu'], firewall: 'active', auth_failed: 3, ...sec } });
  // До первого security-пакета принять эталон нельзя
  assert.equal((await call(`/api/monitors/${id}/security-baseline`, { method: 'POST', headers })).status, 409);
  assert.equal((await push(call, id, push_key, body({}), String(Date.now() - 20000))).status, 202);
  let m = (await (await call('/api/snapshot', { headers })).json()).monitors[0];
  assert.deepEqual(m.security_baseline.ports, [22, 443]);
  assert.equal(m.status, 'up');
  // Новый порт и новый админ — предупреждение, но эталон не меняется сам
  assert.equal((await push(call, id, push_key, body({ listen_ports: [22, 443, 4444], admins: ['ubuntu', 'mallory'] }), String(Date.now() - 10000))).status, 202);
  m = (await (await call('/api/snapshot', { headers })).json()).monitors[0];
  assert.match(m.result.detail, /Новые открытые порты: 4444/);
  assert.match(m.result.detail, /Новые администраторы: mallory/);
  assert.deepEqual(m.result.metrics.security.new_ports, [4444]);
  assert.deepEqual(m.security_baseline.ports, [22, 443]);
  // Эталон из формы подменить нельзя: PUT игнорирует security_baseline
  await call(`/api/monitors/${id}`, { method: 'PUT', headers, body: JSON.stringify({ security_baseline: { ports: [1], admins: [] } }) });
  m = (await (await call('/api/snapshot', { headers })).json()).monitors[0];
  assert.deepEqual(m.security_baseline.ports, [22, 443]);
  // PUT сбрасывает состояние — агент присылает пакет снова
  assert.equal((await push(call, id, push_key, body({ listen_ports: [22, 443, 4444], admins: ['ubuntu', 'mallory'] }), String(Date.now() - 5000))).status, 202);
  // «Принять как норму» берёт последний пакет с сервера; следующий такой же пакет уже без предупреждения
  assert.equal((await call(`/api/monitors/${id}/security-baseline`, { method: 'POST', headers })).status, 200);
  assert.equal((await push(call, id, push_key, body({ listen_ports: [22, 443, 4444], admins: ['ubuntu', 'mallory'] }))).status, 202);
  m = (await (await call('/api/snapshot', { headers })).json()).monitors[0];
  assert.deepEqual(m.security_baseline.ports, [22, 443, 4444]);
  assert.doesNotMatch(m.result.detail, /Новые/);
  // Выключенный файрвол — предупреждение
  const r = resultFromMetrics({ cpu_warn: 90, ram_warn: 90, disk_warn: 90, security_baseline: { ports: [], admins: [] } }, sanitizeMetrics({ cpu: 1, ram: 1, disk: 1, security: { firewall: 'inactive', defender: 'off' } }));
  assert.equal(r.status, 'degraded');
  assert.match(r.detail, /Файрвол выключен/);
});
