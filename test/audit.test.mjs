import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';

test('аудит: действия попадают в цепочку, тела не пишутся, подделка обнаруживается', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-audit-'));
  const anchorFile = path.join(dir, 'anchors.log');
  const key = 'test-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: path.join(dir, 'data'), accessKey: key, startEngine: false, auditAnchorFile: anchorFile });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, o = {}) => fetch(app.origin + route, o);
  const bad = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: 'wrong-key-wrong-key' }) });
  assert.equal(bad.status, 401);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  const tok = await (await call('/api/access/tokens', { method: 'POST', headers, body: JSON.stringify({ name: 'ci', role: 'viewer' }) })).json();
  const { id } = await (await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: 'web', kind: 'http', target: 'https://example.com', interval_seconds: 60 }) })).json();
  await call(`/api/monitors/${id}`, { method: 'DELETE', headers });
  // viewer не может читать журнал
  const viewer = { Authorization: `Bearer ${tok.token}` };
  assert.equal((await call('/api/audit', { headers: viewer })).status, 403);
  // Отказ в правах тоже фиксируется
  assert.equal((await call('/api/check', { method: 'POST', headers: viewer })).status, 403);

  const log = await (await call('/api/audit', { headers })).json();
  const actions = log.map(e => `${e.action} ${e.status}`).reverse();
  assert.deepEqual(actions, ['POST /api/login 401', 'POST /api/login 200', 'POST /api/access/tokens 201', 'POST /api/monitors 201', 'DELETE /api/monitors/:id 200', 'POST /api/check 403']);
  assert.equal(log[1].target, id);
  assert.equal(log.at(-2).actor.label, 'ACCESS_KEY');
  assert.equal(log[0].actor.role, 'viewer');
  // Токен из ответа и ключ доступа не попали в журнал
  const raw = JSON.stringify(app.store.db.prepare('SELECT * FROM audit_log').all());
  assert.ok(!raw.includes(tok.token) && !raw.includes(key));

  const ok = await (await call('/api/audit/verify', { headers })).json();
  assert.deepEqual([ok.ok, ok.count], [true, 6]);
  // Штатно изменить и удалить нельзя
  assert.throws(() => app.store.db.exec("UPDATE audit_log SET status=200 WHERE seq=6"), /append-only/);
  assert.throws(() => app.store.db.exec('DELETE FROM audit_log WHERE seq=1'), /append-only/);
  // Злоумышленник с доступом к файлу снимает триггер и правит запись → проверка показывает место
  app.store.db.exec("DROP TRIGGER audit_no_update; UPDATE audit_log SET status=200 WHERE seq=6");
  assert.deepEqual(await (await call('/api/audit/verify', { headers })).json(), { ok: false, count: 5, broken_at: 6 });
  // Якорь вне базы ловит даже полностью пересчитанную цепочку
  const head = app.audit.head();
  app.audit.anchor();
  const line = readFileSync(anchorFile, 'utf8').trim().split('\n').at(-1);
  assert.match(line, new RegExp(`seq=${head.seq} hash=${head.hash}`));
  assert.equal(app.audit.verify({ seq: 6, hash: 'f'.repeat(64) }).ok, false);
});
