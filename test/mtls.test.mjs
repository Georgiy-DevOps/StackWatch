import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from '../server.mjs';
import { sign } from '../lib/ingest.mjs';
import { normalizeFingerprint } from '../lib/mtls.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
let hasOpenssl = true;
try { execFileSync('openssl', ['version']); } catch { hasOpenssl = false; }
const sh = (args, cwd) => execFileSync('sh', args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] }).toString();

function post(port, id, key, ca, client, body = JSON.stringify({ cpu: 1, ram: 2, disk: 3 })) {
  const ts = String(Date.now());
  return new Promise((resolve, reject) => {
    const req = https.request({ host: '127.0.0.1', port, path: `/api/ingest/${id}`, method: 'POST', servername: 'localhost', ca, ...client,
      headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(key, id, ts, body) } }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', reject); req.end(body);
  });
}

test('mTLS: CN привязан к проверке, HMAC обязателен, отзыв, пин и режим required', { skip: !hasOpenssl && 'нет openssl' }, async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-mtls-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pki = path.join(dir, 'pki');
  sh([path.join(root, 'deploy/mtls/ca.sh'), pki, 'localhost']);
  const keyAccess = 'test-access-key-very-long';
  const opts = { port: 0, host: '127.0.0.1', dataDir: path.join(dir, 'data'), accessKey: keyAccess, startEngine: false, mtlsPort: 0, mtlsCert: path.join(pki, 'server.crt'), mtlsKey: path.join(pki, 'server.key'), mtlsCa: path.join(pki, 'ca.crt') };
  let app = await createApp({ ...opts, mtlsMode: 'optional' });
  t.after(() => app.close());
  const login = await fetch(`${app.origin}/api/login`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: keyAccess }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  const add = async name => (await fetch(`${app.origin}/api/monitors`, { method: 'POST', headers, body: JSON.stringify({ name, kind: 'push', target: name, interval_seconds: 30 }) })).json();
  const a = await add('host-a'), b = await add('host-b');
  // Ключ создаётся «на хосте», CA подписывает только CSR
  const host = path.join(dir, 'host-a');
  sh([path.join(root, 'deploy/mtls/agent-csr.sh'), a.id, host]);
  const signed = sh([path.join(root, 'deploy/mtls/sign-agent.sh'), pki, path.join(host, 'agent.csr'), a.id], dir);
  assert.throws(() => sh([path.join(root, 'deploy/mtls/sign-agent.sh'), pki, path.join(host, 'agent.csr'), b.id], dir), /не совпадает/);
  const fp = normalizeFingerprint(/Fingerprint=(.+)/.exec(signed)[1]);
  const ca = readFileSync(path.join(pki, 'ca.crt'));
  const client = { cert: readFileSync(path.join(dir, `agent-${a.id}.crt`)), key: readFileSync(path.join(host, 'agent.key')) };
  const port = app.mtls.server.address().port;

  assert.equal(await post(port, a.id, a.push_key, ca, client), 202);
  // Сертификат хоста A не подходит для B, даже с верным ключом B
  await new Promise(r => setTimeout(r, 5100));
  assert.equal(await post(port, b.id, b.push_key, ca, client), 403);
  // Сертификат без верной HMAC-подписи — 401
  assert.equal(await post(port, a.id, b.push_key, ca, client), 401);
  // Без клиентского сертификата рукопожатие не проходит
  await assert.rejects(post(port, a.id, a.push_key, ca, {}));
  // На mTLS-порту нет ничего, кроме ingest
  // Пин чужого отпечатка → отказ; верного → приём
  assert.equal((await fetch(`${app.origin}/api/monitors/${a.id}/mtls`, { method: 'PUT', headers, body: JSON.stringify({ fingerprint: 'AA'.repeat(32) }) })).status, 200);
  assert.equal(await post(port, a.id, a.push_key, ca, client), 403);
  await fetch(`${app.origin}/api/monitors/${a.id}/mtls`, { method: 'PUT', headers, body: JSON.stringify({ fingerprint: fp }) });
  assert.equal(await post(port, a.id, a.push_key, ca, client), 202);
  // В optional обычный путь ещё работает (миграция)
  await new Promise(r => setTimeout(r, 5100));
  const body = JSON.stringify({ cpu: 1, ram: 2, disk: 3 }), ts = String(Date.now());
  assert.equal((await fetch(`${app.origin}/api/ingest/${a.id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(a.push_key, a.id, ts, body) } })).status, 202);
  // Отзыв
  await fetch(`${app.origin}/api/mtls/revoke`, { method: 'POST', headers, body: JSON.stringify({ fingerprint: fp }) });
  await new Promise(r => setTimeout(r, 5100));
  assert.equal(await post(port, a.id, a.push_key, ca, client), 403);
  await app.close();

  // required: обычный ingest закрыт
  app = await createApp({ ...opts, mtlsMode: 'required' });
  const ts2 = String(Date.now() + 10000);
  const r = await fetch(`${app.origin}/api/ingest/${b.id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts2, 'X-StackWatch-Signature': sign(b.push_key, b.id, ts2, body) } });
  assert.equal(r.status, 403);
});
