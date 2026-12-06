import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { sanitizeFim, sanitizePackages, fimDiff } from '../lib/hids.mjs';

const H = c => `h:${c.repeat(32)}`;

test('hids: санитизация путей, подписей и пакетов', () => {
  const f = sanitizeFim({ entries: [['/etc/ssh/sshd_config', H('a')], ['/etc/../shadow', H('b')], ['relative', H('c')], ['/etc/x', 'h:zz'], ['/etc/ssh/sshd_config', H('d')], ['/etc/a b', H('e')]], gaps: ['/root/.ssh', '<script>'], source: 'evil' });
  assert.deepEqual(f.entries, [['/etc/ssh/sshd_config', H('a')]]);
  assert.deepEqual(f.gaps, ['/root/.ssh']);
  assert.equal(f.source, 'agent');
  assert.equal(sanitizePackages({ ecosystem: 'Debian:12; rm', list: [['bash', '5.2']] }), null);
  assert.deepEqual(sanitizePackages({ ecosystem: 'Ubuntu:24.04:LTS', list: [['openssl', '3.0.13-0ubuntu3'], ['Bad Name', '1'], ['x', 'v;1']] }).list, [['openssl', '3.0.13-0ubuntu3']]);
  // ld.so.preload тревожит даже без эталона
  assert.deepEqual(fimDiff({ entries: [['/etc/ld.so.preload', H('1')]] }, null).added, ['/etc/ld.so.preload']);
});

test('hids: эталон файлов, тревога на изменение, «принять как норму», пакеты не в истории, CVE через OSV', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-hids-'));
  const cveFetch = async () => new Response('{"results":[]}');
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: 'test-access-key-very-long', startEngine: false, cveSource: 'osv', cveFetch });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: 'test-access-key-very-long' }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  const m = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'web-01', kind: 'push', target: 'web', interval_seconds: 30, warning_after_seconds: 0 }) })).json();
  let ts = Date.now() - 50000;
  const push = async payload => {
    ts += 6000; const body = JSON.stringify({ cpu: 5, ram: 5, disk: 5, platform: 'linux', security: { listen_ports: [22], admins: ['ops'] }, ...payload });
    const r = await call(`/api/ingest/${m.id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': String(ts), 'X-StackWatch-Signature': sign(m.push_key, m.id, String(ts), body) } });
    assert.equal(r.status, 202); return JSON.parse(app.store.state(m.id).result);
  };
  const base = [['/etc/ssh/sshd_config', H('a')], ['/etc/sudoers', H('b')], ['/root/.ssh/authorized_keys', 's:' + 'c'.repeat(32)]];
  const packages = { ecosystem: 'Debian:12', list: [['openssl', '3.0.15-1~deb12u1'], ['bash', '5.2.15-2']] };
  let r = await push({ fim: { entries: base, gaps: [] }, packages });
  assert.equal(r.status, 'up');
  assert.deepEqual(app.store.get(m.id).security_baseline.files['/etc/sudoers'], H('b'));
  // Список пакетов не попадает в историю проверок и в snapshot
  assert.ok(!JSON.stringify(app.store.history(m.id)).includes('openssl'));
  assert.ok(!JSON.stringify(app.store.snapshot()).includes('openssl'));

  // Подмена authorized_keys, новый sudoers.d, удалённый sshd_config → предупреждение
  r = await push({ fim: { entries: [['/etc/sudoers', H('b')], ['/root/.ssh/authorized_keys', 's:' + 'd'.repeat(32)], ['/etc/sudoers.d/backdoor', H('e')]], gaps: [] } });
  assert.equal(r.status, 'degraded');
  assert.deepEqual(r.metrics.fim.changed, ['/root/.ssh/authorized_keys']);
  assert.deepEqual(r.metrics.fim.added, ['/etc/sudoers.d/backdoor']);
  assert.deepEqual(r.metrics.fim.removed, ['/etc/ssh/sshd_config']);
  assert.match(r.detail, /Изменены: \/root\/.ssh\/authorized_keys/);
  assert.equal(r.metrics.fim.entries, undefined, 'в историю идёт только diff, не весь список');

  const accept = await call(`/api/monitors/${m.id}/security-baseline`, { method: 'POST', headers });
  assert.equal(accept.status, 200);
  r = await push({ fim: { entries: [['/etc/sudoers', H('b')], ['/root/.ssh/authorized_keys', 's:' + 'd'.repeat(32)], ['/etc/sudoers.d/backdoor', H('e')]], gaps: [] } });
  assert.equal(r.status, 'up');

  // Инвентарь пакетов виден в окне хоста; сверка — фоновой задачей (см. тест CveScanner)
  const detail0 = await (await call(`/api/monitors/${m.id}/detail`, { headers })).json();
  assert.equal(detail0.cve.packages, 2);
  assert.equal(detail0.cve.scanned_at, null);
});

test('hids: CveScanner — OSV-запрос без имён хостов, мусор отброшен', async () => {
  const { CveScanner } = await import('../lib/hids.mjs');
  const settings = new Map();
  const store = { setting: (k, d = null) => settings.has(k) ? settings.get(k) : d, setSetting: (k, v) => settings.set(k, v), all: () => [{ id: 'm1', kind: 'push', name: 'secret-host' }] };
  const calls = [];
  const cve = new CveScanner(store, { source: 'osv', fetchImpl: async (url, init) => { calls.push({ url, init }); const q = JSON.parse(init.body).queries; return new Response(JSON.stringify({ results: q.map(x => x.package.name === 'openssl' ? { vulns: [{ id: 'CVE-2024-0001' }, { id: '<img src=x>' }] } : {}) })); } });
  cve.inventory('m1', { ecosystem: 'Debian:12', list: [['openssl', '3.0.15'], ['bash', '5.2']] });
  await cve.tick();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.osv.dev/v1/querybatch');
  assert.ok(!calls[0].init.body.includes('secret-host'));
  assert.deepEqual(JSON.parse(calls[0].init.body).queries[0], { package: { name: 'openssl', ecosystem: 'Debian:12' }, version: '3.0.15' });
  const rep = cve.report('m1');
  assert.equal(rep.total, 1); assert.deepEqual(rep.vulnerable[0].ids, ['CVE-2024-0001']);
  // Повторный tick без нового инвентаря — без запроса
  await cve.tick(); assert.equal(calls.length, 1);
  // По умолчанию сверка выключена: наружу не ходим
  const off = new CveScanner(store, { fetchImpl: () => { throw Error('не должно вызываться'); } });
  await off.tick(); assert.equal(off.enabled, false);
});

test('hids: агент пишет манифест помощника без сети', () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-fim-'));
  try {
    const out = path.join(dir, 'manifest.json');
    execFileSync(process.execPath, [path.resolve('agent.mjs'), '--fim-manifest', out], { env: { PATH: process.env.PATH } });
    const m = JSON.parse(readFileSync(out, 'utf8'));
    assert.ok(Array.isArray(m.entries) && Array.isArray(m.gaps));
    for (const [p, sig] of m.entries) { assert.match(p, /^\//); assert.match(sig, /^[hs]:[a-f\d]{32}$/); }
    assert.equal(sanitizeFim(m).entries.length, m.entries.length, 'всё, что пишет агент, проходит санитизацию сервера');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
