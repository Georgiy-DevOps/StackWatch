import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { verifyCommand, signCommand } from '../lib/runbooks.mjs';

const wait = ms => new Promise(r => setTimeout(r, ms));

test('подпись команды: свежесть, подмена имени', () => {
  const key = 'd'.repeat(64), id = '11111111-2222-3333-4444-555555555555';
  const c = { id: '99999999-2222-3333-4444-555555555555', runbook: 'restart-nginx', issued_at: Date.now() };
  const signed = { ...c, sig: signCommand(key, id, c) };
  assert.equal(verifyCommand(key, id, signed), true);
  assert.equal(verifyCommand(key, id, { ...signed, runbook: 'restart-db' }), false);
  assert.equal(verifyCommand(key, id, signed, Date.now() + 200000), false);
  assert.equal(verifyCommand('e'.repeat(64), id, signed), false);
});

test('runbooks: operator с подтверждением, одна команда, итог в аудите; viewer не может', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-rb-'));
  const accessKey = 'test-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (r, o = {}) => fetch(app.origin + r, o);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: accessKey }) });
  const admin = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  const mk = async role => (await (await call('/api/access/tokens', { method: 'POST', headers: admin, body: JSON.stringify({ name: role, role }) })).json()).token;
  const op = { Authorization: `Bearer ${await mk('operator')}`, 'Content-Type': 'application/json' };
  const viewer = { Authorization: `Bearer ${await mk('viewer')}`, 'Content-Type': 'application/json' };
  const { id, push_key } = await (await call('/api/monitors', { method: 'POST', headers: admin, body: JSON.stringify({ name: 'web-1', kind: 'push', target: 'web', interval_seconds: 30 }) })).json();
  let ts = Date.now();
  const push = async extra => { ts += 6000; const body = JSON.stringify({ cpu: 1, ram: 1, disk: 1, ...extra }); const r = await call(`/api/ingest/${id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': String(ts), 'X-StackWatch-Signature': sign(push_key, id, String(ts), body) } }); return r.json(); };
  // Хост ещё не объявлял runbook
  assert.equal((await call(`/api/monitors/${id}/runbooks/restart-nginx`, { method: 'POST', headers: op, body: JSON.stringify({ confirm: 'restart-nginx' }) })).status, 409);
  // ts в будущем по отношению к часам хаба — укладываемся в окно ±60 с
  ts = Date.now() - 50000;
  await push({ runbooks: ['restart-nginx', 'BAD NAME'] });
  assert.equal((await call(`/api/monitors/${id}/runbooks/restart-nginx`, { method: 'POST', headers: viewer, body: JSON.stringify({ confirm: 'restart-nginx' }) })).status, 403);
  assert.equal((await call(`/api/monitors/${id}/runbooks/restart-nginx`, { method: 'POST', headers: op, body: '{}' })).status, 422);
  assert.equal((await call(`/api/monitors/${id}/runbooks/restart-db`, { method: 'POST', headers: op, body: JSON.stringify({ confirm: 'restart-db' }) })).status, 409);
  const job = await (await call(`/api/monitors/${id}/runbooks/restart-nginx`, { method: 'POST', headers: op, body: JSON.stringify({ confirm: 'restart-nginx' }) })).json();
  assert.equal(job.status, 'pending');
  // Вторая команда, пока первая не завершена, — отказ
  assert.equal((await call(`/api/monitors/${id}/runbooks/restart-nginx`, { method: 'POST', headers: op, body: JSON.stringify({ confirm: 'restart-nginx' }) })).status, 409);
  // Агент получает подписанную команду ровно один раз
  const r1 = await push({ runbooks: ['restart-nginx'] });
  assert.equal(r1.command.runbook, 'restart-nginx');
  assert.equal(verifyCommand(push_key, id, r1.command), true);
  const r2 = await push({ runbooks: ['restart-nginx'] });
  assert.equal(r2.command, undefined);
  // Итог → статус и запись в аудите
  await push({ runbooks: ['restart-nginx'], runbook_results: [{ id: job.id, ok: true, code: 0, detail: 'nginx.service перезапущен' }] });
  const list = await (await call(`/api/monitors/${id}/runbooks`, { headers: viewer })).json();
  assert.equal(list.jobs[0].status, 'ok');
  assert.deepEqual(list.available, ['restart-nginx']);
  const audit = await (await call('/api/audit', { headers: admin })).json();
  const actions = audit.map(e => `${e.action} ${e.status}`);
  assert.ok(actions.includes('runbook restart-nginx 200'));
  assert.ok(actions.includes('POST /api/monitors/:id/runbooks/restart-nginx 202'));
  assert.ok(actions.includes('POST /api/monitors/:id/runbooks/restart-nginx 403'), 'отказ viewer тоже в журнале');
  assert.equal(audit.find(e => e.action === 'runbook restart-nginx').detail.requested_by.role, 'operator');
});

test('агент: команда выполняется только из локального allowlist, без shell, итог возвращается', { timeout: 60000 }, async t => {
  const { spawn } = await import('node:child_process');
  const { writeFileSync, readFileSync, existsSync, chmodSync, mkdirSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  if (process.platform !== 'linux') return t.skip('linux');
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-rb-agent-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: path.join(dir, 'data'), startEngine: false });
  const bin = path.join(dir, 'bin'); mkdirSync(bin);
  // Подменный systemctl записывает аргументы: проверяем, что юнит пришёл отдельным аргументом
  writeFileSync(path.join(bin, 'systemctl'), `#!/bin/sh\nif [ "$1" = restart ]; then printf '%s\\n' "$@" > ${dir}/called; fi\nexit 0\n`); chmodSync(path.join(bin, 'systemctl'), 0o755);
  writeFileSync(path.join(dir, 'runbooks.json'), JSON.stringify({ 'restart-nginx': { restart: 'nginx.service' }, 'evil': { restart: 'x; rm -rf /' } }));
  const id = app.store.add({ name: 'h', kind: 'push', target: 'h', interval_seconds: 10, timeout_ms: 5000, environment: 'prod', enabled: true, push_key: 'f'.repeat(64), cpu_warn: 99, ram_warn: 99, disk_warn: 99 });
  const agentPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'agent.mjs');
  const agent = spawn(process.execPath, [agentPath], { env: { PATH: `${bin}:${process.env.PATH}`, STACKWATCH_URL: app.origin, MONITOR_ID: id, PUSH_KEY: 'f'.repeat(64), PUSH_INTERVAL: '10', AGENT_RUNBOOKS: '1', AGENT_RUNBOOKS_FILE: path.join(dir, 'runbooks.json'), AGENT_SECURITY: '0' }, stdio: 'ignore' });
  t.after(async () => { agent.kill(); await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const until = async (fn, ms = 20000) => { const end = Date.now() + ms; while (Date.now() < end) { if (await fn()) return true; await wait(200); } return false; };
  assert.ok(await until(() => JSON.parse(app.store.state(id)?.result ?? 'null')?.metrics?.runbooks?.length), 'агент объявил runbooks');
  assert.deepEqual(JSON.parse(app.store.state(id).result).metrics.runbooks, ['restart-nginx'], 'evil отброшен локальной валидацией');
  const job = app.runbooks.request(app.store.get(id), 'restart-nginx', { role: 'operator' }, 'restart-nginx');
  assert.ok(await until(() => existsSync(path.join(dir, 'called')), 25000), 'systemctl вызван');
  assert.deepEqual(readFileSync(path.join(dir, 'called'), 'utf8').trim().split('\n'), ['restart', '--no-ask-password', '--', 'nginx.service']);
  assert.ok(await until(() => app.runbooks.list(id)[0].status === 'ok', 25000), 'итог вернулся на хаб');
  assert.equal(app.runbooks.list(id)[0].id, job.id);
});
