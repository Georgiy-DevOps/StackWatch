import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { startHeartbeat } from '../lib/hubmetrics.mjs';
import { Watchdog } from '../watchdog.mjs';

test('/metrics и /healthz: метрики хаба, ключ наблюдателя, учёт ingest', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-metrics-'));
  const pings = [];
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, healthToken: 'h'.repeat(32), heartbeatUrl: 'https://hc.example/ping/abc', heartbeatFetch: async u => pings.push(String(u)) });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const auth = { Authorization: `Bearer ${'h'.repeat(32)}` };
  assert.equal((await fetch(`${app.origin}/metrics`)).status, 401);
  const id = app.store.add({ name: 'p', kind: 'push', target: 'p', interval_seconds: 30, timeout_ms: 5000, environment: 'prod', enabled: true, push_key: 'a'.repeat(64) });
  const body = JSON.stringify({ cpu: 1, ram: 1, disk: 1 }), ts = String(Date.now());
  await fetch(`${app.origin}/api/ingest/${id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign('a'.repeat(64), id, ts, body) } });
  await fetch(`${app.origin}/api/ingest/${id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': '0'.repeat(64) } });
  const text = await (await fetch(`${app.origin}/metrics`, { headers: auth })).text();
  assert.match(text, /stackwatch_ingest_requests_total\{result="accepted"\} 1/);
  assert.match(text, /stackwatch_ingest_requests_total\{result="rejected"\} 1/);
  assert.match(text, /stackwatch_ingest_duration_seconds_count 2/);
  assert.match(text, /stackwatch_db_bytes [1-9]\d*/);
  assert.match(text, /stackwatch_outbox_pending 0/);
  const health = await (await fetch(`${app.origin}/healthz`, { headers: auth })).json();
  assert.deepEqual(health.warnings, []);
  assert.equal(health.outbox.pending, 0);
  // Застрявшая очередь → предупреждение
  app.store.db.prepare('INSERT INTO outbox(id,payload,attempts,channel,destination) VALUES (?,?,5,?,?)').run('x', JSON.stringify({ timestamp: new Date(Date.now() - 3600000).toISOString() }), 'telegram', 'd');
  assert.deepEqual(app.hubMetrics.warnings(), ['outbox_failed:1']);
  // Движок запущен и исправен — heartbeat ушёл на внешний URL
  assert.deepEqual(pings, ['https://hc.example/ping/abc']);
});

test('heartbeat: только https без логина, пинг только когда исправен', async () => {
  assert.throws(() => startHeartbeat({ url: 'http://x/ping', healthy: () => true }), /https/);
  assert.throws(() => startHeartbeat({ url: 'https://u:p@x/ping', healthy: () => true }), /credentials/);
  let ok = false; const calls = [];
  const hb = startHeartbeat({ url: 'https://x/ping', healthy: () => ok, fetchImpl: async u => calls.push(u) });
  await hb.ping(); ok = true; await hb.ping(); hb.stop();
  assert.equal(calls.length, 1);
});

test('watchdog: предупреждения хаба → один алерт на смену набора и снятие', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-wd-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let warnings = [];
  const events = [];
  const w = new Watchdog({ url: 'http://127.0.0.1:1/healthz', token: 't'.repeat(32), directory: dir, channels: [{ channel: 'webhook', url: 'http://127.0.0.1:2' }], repeat: 0,
    fetchImpl: async () => { const now = Date.now(); return new Response(JSON.stringify({ service: 'pulsewatch', ok: true, timestamp: now, last_tick: now - 1, warnings })); }, sender: async (_, e) => events.push(e) });
  await w.check();
  warnings = ['outbox_failed:2', '<script>evil'];
  await w.check(); await w.check();
  warnings = [];
  await w.check();
  assert.deepEqual(events.map(e => e.event), ['degraded', 'recovered']);
  assert.match(events[0].message, /не доставляются/);
  assert.ok(!events[0].message.includes('<script>'));
});
