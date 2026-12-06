import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, mkdirSync, chmodSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { sanitizeInventory, inventoryRisks, inventoryDiff } from '../lib/inventory.mjs';

const base = () => ({
  os: { name: 'Ubuntu', version: '24.04', kernel: '6.8.0-49-generic', arch: 'x64', virt: 'kvm', timezone: 'Europe/Moscow' },
  cpu: { model: 'AMD EPYC', cores: 2, threads: 4 },
  memory: { total_mb: 7940, swap_mb: 0 },
  volumes: [{ mount: '/', fs: 'ext4', size_gb: 79.5 }],
  net: [{ name: 'eth0', addrs: ['10.0.0.5/24'] }],
  settings: { 'ssh.permit_root_login': 'prohibit-password', 'ssh.password_auth': 'no', 'updates.auto': 'on', 'kernel.aslr': 2 }
});

test('inventory: санитизация — только allowlist, адреса проверяются, без bidi', () => {
  const raw = base();
  raw.settings['ssh.password_auth'] = 'maybe';
  raw.settings['secret.token'] = 'hunter2';
  raw.settings['ssh.ports'] = [22, 70000, 'x', 2222];
  raw.net.push({ name: 'eth1', addrs: ['999.1.1.1/24', '10.1.1.1/40', 'fd00::1/64', '<script>'] });
  raw.os.name = 'Ubuntu‮gnp.exe';
  raw.evil = { a: 1 };
  const s = sanitizeInventory(raw);
  assert.equal(s.settings['ssh.password_auth'], undefined);
  assert.equal(s.settings['secret.token'], undefined);
  assert.deepEqual(s.settings['ssh.ports'], [22, 2222]);
  assert.deepEqual(s.net[1].addrs, ['fd00::1/64']);
  assert.equal(s.os.name, 'Ubuntugnp.exe');
  assert.equal(s.evil, undefined);
  assert.equal(sanitizeInventory({ foo: 1 }), null);
  assert.equal(sanitizeInventory([1]), null);
});

test('inventory: риски и отличия', () => {
  const a = sanitizeInventory(base());
  assert.deepEqual(inventoryRisks(a), []);
  const b = sanitizeInventory({ ...base(), settings: { 'ssh.permit_root_login': 'yes', 'ssh.password_auth': 'yes', 'updates.auto': 'off', 'kernel.aslr': 2, 'smb.v1': 'on' } });
  const risks = inventoryRisks(b);
  assert.equal(risks.find(r => r.key === 'ssh.permit_root_login').level, 'crit');
  assert.ok(risks.some(r => r.key === 'updates.auto'));
  assert.equal(risks.find(r => r.key === 'smb.v1').level, 'crit');
  const c = sanitizeInventory({ ...base(), os: { ...base().os, kernel: '6.8.0-51-generic' }, memory: { total_mb: 7945, swap_mb: 0 }, net: [{ name: 'eth0', addrs: ['10.0.0.6/24'] }], volumes: [{ mount: '/', fs: 'ext4', size_gb: 79.5 }, { mount: '/data', fs: 'xfs', size_gb: 500 }] });
  const diff = inventoryDiff(a, c);
  assert.ok(diff.includes('Ядро: 6.8.0-49-generic → 6.8.0-51-generic'));
  assert.ok(diff.some(d => d.startsWith('Том добавлен: /data')));
  assert.ok(diff.includes('Новый адрес: eth0 10.0.0.6/24') && diff.includes('Адрес пропал: eth0 10.0.0.5/24'));
  // +5 МБ RAM после обновления ядра — не изменение
  assert.ok(!diff.some(d => d.startsWith('RAM')));
  assert.deepEqual(inventoryDiff(a, a), []);
});

test('inventory: агент разбирает sshd_config по правилам sshd и не шлёт лишнего', t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-inv-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(path.join(dir, 'sshd_config.d'));
  // Include в начале (как в Ubuntu): значение из 10-*.conf побеждает основной файл
  writeFileSync(path.join(dir, 'sshd_config'), 'Include sshd_config.d/*.conf\nPort 22\nPasswordAuthentication no\nPermitRootLogin no\n# HostKey /etc/ssh/secret\nMatch User git\n  PasswordAuthentication yes\n');
  writeFileSync(path.join(dir, 'sshd_config.d', '10-local.conf'), 'PasswordAuthentication yes\nPort 2222\n');
  writeFileSync(path.join(dir, 'sshd_config.d', 'ignored.txt'), 'PermitRootLogin yes\n');
  const run = () => JSON.parse(execFileSync(process.execPath, [path.resolve('agent.mjs'), '--collect-once'], {
    env: { PATH: process.env.PATH, AGENT_SSHD_CONFIG: path.join(dir, 'sshd_config'), AGENT_SECURITY: '0', AGENT_HIDS: '0', AGENT_TOP: '0', AGENT_GATE: '0' }, encoding: 'utf8'
  }));
  const out = run();
  if (process.platform !== 'linux') return t.skip('разбор Linux-инвентаря');
  const s = out.inventory.settings;
  assert.equal(s['ssh.password_auth'], 'yes');
  assert.equal(s['ssh.permit_root_login'], 'no');
  assert.deepEqual(s['ssh.ports'], [2222, 22]);
  assert.equal(s['ssh.x11_forwarding'], 'no'); // умолчание OpenSSH
  assert.equal(s['ssh.partial'], undefined);
  assert.match(out.inventory.digest, /^[a-f\d]{64}$/);
  assert.ok(!JSON.stringify(out).includes('secret'));
  // Помощник stackwatch-fim кладёт в манифест только разобранные ключи sshd
  const manifest = path.join(dir, 'manifest.json');
  execFileSync(process.execPath, [path.resolve('agent.mjs'), '--fim-manifest', manifest], { env: { PATH: process.env.PATH, AGENT_SSHD_CONFIG: path.join(dir, 'sshd_config') } });
  const helper = JSON.parse(readFileSync(manifest, 'utf8')).sshd;
  assert.equal(helper['ssh.password_auth'], 'yes');
  assert.ok(Object.keys(helper).every(k => k.startsWith('ssh.')));
  // Закрытый файл в Include (0600 у cloud-init) — помечаем снимок как частичный
  if (process.getuid?.() !== 0) {
    chmodSync(path.join(dir, 'sshd_config.d', '10-local.conf'), 0o000);
    assert.equal(run().inventory.settings['ssh.partial'], true);
  }
});

test('inventory: приём, история, оповещение о новом риске, права', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-inv-'));
  const key = 'test-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey: key, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  const { id, push_key } = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'inv-host', kind: 'push', target: 'Ubuntu', interval_seconds: 30 }) })).json();
  let last = 0;
  const push = async inventory => {
    const body = JSON.stringify({ cpu: 1, ram: 2, disk: 3, platform: 'linux', hostname: `inv-${id}`, ...(inventory ? { inventory } : {}) });
    const ts = String(last = Math.max(Date.now(), last + 6000));
    const r = await call(`/api/ingest/${id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(push_key, id, ts, body) } });
    assert.equal(r.status, 202);
  };
  const get = async () => (await call(`/api/monitors/${id}/inventory`, { headers })).json();
  assert.equal((await get()).data, null);
  await push(base());
  let inv = await get();
  assert.equal(inv.data.os.kernel, '6.8.0-49-generic');
  assert.deepEqual(inv.risks, []);
  assert.deepEqual(inv.history, []);
  assert.ok(inv.settings.some(s => s.label === 'SSH PasswordAuthentication' && s.value === 'no'));
  // Инвентарь не попадает в историю проверок
  assert.ok(!JSON.stringify(app.store.history(id)).includes('6.8.0-49'));
  // Пакет без инвентаря ничего не меняет
  await push(null);
  assert.equal((await get()).history.length, 0);
  // Кто-то включил вход по паролю → история + риск
  const changed = base(); changed.settings['ssh.password_auth'] = 'yes';
  await push(changed);
  inv = await get();
  assert.equal(inv.history.length, 1);
  assert.match(inv.history[0].items[0], /PasswordAuthentication: no → yes/);
  assert.ok(inv.risks.some(r => r.key === 'ssh.password_auth'));
  // viewer не видит адреса и слабые места
  const vt = await (await call('/api/access/tokens', { method: 'POST', headers, body: JSON.stringify({ name: 'v', role: 'viewer' }) })).json();
  assert.equal((await call(`/api/monitors/${id}/inventory`, { headers: { Authorization: `Bearer ${vt.token}` } })).status, 403);
  // Удалённый хост — 404
  await call(`/api/monitors/${id}`, { method: 'DELETE', headers });
  assert.equal((await call(`/api/monitors/${id}/inventory`, { headers })).status, 404);
});
