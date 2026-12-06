import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { ftsQuery, redact, sanitizeLogs } from '../lib/logs.mjs';

test('маскировка секретов и безопасный FTS-запрос', () => {
  const s = redact('login ok password=hunter2 Authorization: Bearer abc.def token: "x y" key AKIAABCDEFGHIJKLMNOP sw_' + 'a'.repeat(64));
  assert.ok(!/hunter2|abc\.def|x y|AKIAABCD|aaaaaaaa/.test(s), s);
  assert.equal(ftsQuery('nginx NEAR(a b) "x" OR *:'), '"nginx" "NEAR" "a" "b" "x" "OR"');
  assert.equal(ftsQuery('  '), '');
  const l = sanitizeLogs([{ ts: 1, priority: 9, unit: 'nginx.service;rm', message: 'a\u0007b' }, { ts: 0, message: 'x' }]);
  assert.deepEqual(l, [{ ts: 1, priority: 4, unit: 'nginx.servicerm', message: 'a b' }]);
});

test('журнал: приём от агента, поиск по словам, фильтр уровня, удаление вместе с хостом', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-logs-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const key = '1'.repeat(64);
  const id = app.store.add({ name: 'web', kind: 'push', target: 'w', interval_seconds: 30, timeout_ms: 5000, environment: 'prod', enabled: true, push_key: key, cpu_warn: 99, ram_warn: 99, disk_warn: 99 });
  const now = Date.now();
  const body = JSON.stringify({ cpu: 1, ram: 1, disk: 1, logs: [
    { ts: now - 3000, priority: 3, unit: 'nginx.service', message: 'upstream timed out while connecting to upstream' },
    { ts: now - 2000, priority: 4, unit: 'sshd.service', message: 'Подключение отклонено: password=secret123' },
    { ts: now - 1000, priority: 2, unit: 'kernel', message: 'Out of memory: Killed process 1234 (cs2)' }] });
  const ts = String(now);
  assert.equal((await fetch(`${app.origin}/api/ingest/${id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(key, id, ts, body) } })).status, 202);
  const get = async qs => (await fetch(`${app.origin}/api/monitors/${id}/logs?${qs}`)).json();
  assert.equal((await get('')).length, 3);
  assert.deepEqual((await get('q=timed%20upstream')).map(r => r.unit), ['nginx.service']);
  assert.deepEqual((await get('q=' + encodeURIComponent('отклонено'))).map(r => r.unit), ['sshd.service']);
  assert.ok(!JSON.stringify(await get('')).includes('secret123'), 'пароль замаскирован на хабе');
  assert.deepEqual((await get('priority=2')).map(r => r.unit), ['kernel']);
  assert.equal((await fetch(`${app.origin}/api/monitors/${id}/logs?q=${encodeURIComponent('a"b NEAR(')}`)).status, 200, 'синтаксис FTS не ломает запрос');
  // Строки журнала не попадают в историю проверок
  assert.ok(!JSON.stringify(app.store.history(id)).includes('upstream'));
  await fetch(`${app.origin}/api/monitors/${id}`, { method: 'DELETE', headers: { Origin: app.origin } });
  assert.equal(app.store.db.prepare('SELECT count(*) n FROM host_logs').get().n, 0);
});
