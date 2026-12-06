import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { LoginAnomalies, loadAsnDb, lookupAsn, networkKey, parseQuiet, sanitizeLogins } from '../lib/anomaly.mjs';

const memStore = () => { const s = new Map(); return { setting: (k, f) => s.has(k) ? structuredClone(s.get(k)) : f, setSetting: (k, v) => s.set(k, structuredClone(v)), queued: [], enqueue(...a) { this.queued.push(a); } }; };

test('аномалии: обучение, новая сеть, новый пользователь, тихие часы, sudo', () => {
  const store = memStore(), day = 86400000, t0 = Date.UTC(2026, 0, 1, 12);
  const a = new LoginAnomalies(store, { quiet: parseQuiet('00-06'), timezone: 'Europe/Moscow', learnDays: 7 });
  // Обучение: ничего не тревожит
  assert.deepEqual(a.observe('m', { logins: [{ user: 'deploy', ip: '203.0.113.7' }], sudo: [{ user: 'deploy', as: 'root' }] }, t0), []);
  const later = t0 + 8 * day;
  assert.deepEqual(a.observe('m', { logins: [{ user: 'deploy', ip: '203.0.113.99' }] }, later), [], 'та же /24 — норма');
  const f = a.observe('m', { logins: [{ user: 'deploy', ip: '198.51.100.5' }, { user: 'mallory', ip: '198.51.100.5' }], sudo: [{ user: 'mallory', as: 'root' }, { user: 'deploy', as: 'root' }] }, later);
  assert.deepEqual(f.map(x => x.kind), ['new_network', 'new_user', 'new_sudo']);
  // 02:00 по Москве = 23:00 UTC
  const night = Date.UTC(2026, 0, 10, 23);
  assert.deepEqual(a.observe('m', { logins: [{ user: 'deploy', ip: '203.0.113.7' }] }, night).map(x => x.kind), ['quiet_hours']);
  assert.equal(a.list().length, 4);
});

test('ASN: офлайн-база, сеть = ASN вместо /24', t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-asn-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(path.join(dir, 'asn.tsv'), '1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n10.0.0.0\t10.255.255.255\t0\tNone\tNot routed\n203.0.113.0\t203.0.113.255\t64500\tRU\tEXAMPLE-ISP\n');
  const db = loadAsnDb(path.join(dir, 'asn.tsv'));
  assert.equal(lookupAsn(db, '203.0.113.50').asn, 64500);
  assert.equal(lookupAsn(db, '8.8.8.8'), null);
  assert.equal(networkKey('203.0.113.50', db).key, 'AS64500');
  assert.equal(networkKey('8.8.8.8', db).key, '8.8.8.0/24');
  assert.equal(networkKey('2001:db8:1:2::5').key, '2001:db8:1::/48');
});

test('санитизация: мусор и инъекции отбрасываются', () => {
  const out = sanitizeLogins({ logins: [{ user: 'root', ip: '1.2.3.4', method: 'publickey' }, { user: 'a b;rm -rf', ip: '1.2.3.4' }, { user: 'x', ip: 'not-ip', method: 'evil' }], sudo: [{ user: 'deploy', as: 'root', command: 'secret' }] });
  assert.deepEqual(out, { logins: [{ user: 'root', ip: '1.2.3.4', method: 'publickey' }, { user: 'x', ip: null, method: 'other' }], sudo: [{ user: 'deploy', as: 'root' }] });
});

test('интеграция: агент сообщает вход с новой сети → уведомление в очереди', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-anom-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, startEngine: false, loginLearnDays: 0, notificationSender: async () => {} });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  app.notifications.save({ enabled: true, token: '123456:' + 'A'.repeat(35), chat_id: '1' });
  const key = 'b'.repeat(64);
  const id = app.store.add({ name: 'web-1', kind: 'push', target: 'web-1', interval_seconds: 30, timeout_ms: 5000, environment: 'prod', enabled: true, push_key: key });
  const body = JSON.stringify({ cpu: 1, ram: 1, disk: 1, security: { listen_ports: [22], admins: ['root'], logins: [{ user: 'root', ip: '198.51.100.5', method: 'password' }] } });
  const ts = String(Date.now());
  const r = await fetch(`${app.origin}/api/ingest/${id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(key, id, ts, body) } });
  assert.equal(r.status, 202);
  const queued = app.store.db.prepare("SELECT payload FROM outbox").all().map(r => JSON.parse(r.payload)).filter(p => /Подозрительный вход/.test(p.message));
  assert.equal(queued.length, 1);
  assert.match(queued[0].message, /root .*198\.51\.100\.0\/24/);
  const list = await (await fetch(`${app.origin}/api/security/anomalies`)).json();
  assert.equal(list[0].kind, 'new_user');
});
