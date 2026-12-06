// Самообновление хаба: проверяльщик релиза (verify-release.mjs) и инварианты скриптов.
// Сквозной сценарий на Docker — test/hub-update-e2e.sh (запускается вручную, нужен root).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildManifest, signRelease } from '../deploy/release/release.mjs';
import { generate } from '../lib/minisign.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const verifier = path.join(root, 'deploy/update/verify-release.mjs');
const commit = 'c'.repeat(40);
const run = (...args) => spawnSync(process.execPath, [verifier, ...args], { encoding: 'utf8' });

test('verify-release.mjs принимает подпись из release.mjs, отклоняет откат, подмену и чужой ключ', t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-hubupd-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const k = generate(), pub = path.join(dir, 'release.pub');
  writeFileSync(pub, k.publicMinisign);
  const m = buildManifest('3.1.0', commit, dir); signRelease(k.privatePem, dir);
  const args = min => ['release', pub, path.join(dir, 'release.json'), path.join(dir, 'release.json.minisig'), min];
  const ok = run(...args('3.0.9'));
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout.trim(), `3.1.0 ${commit} ${m.agent.version} ${m.agent.sha256}`);
  assert.equal(run(...args('3.1.0')).status, 10, 'та же версия — обновлять нечего');
  assert.equal(run(...args('3.2.0')).status, 11, 'старая версия — откат');
  assert.equal(run('agent', pub, path.join(dir, 'agent.mjs'), path.join(dir, 'agent.mjs.minisig')).stdout.trim(), m.agent.version);
  const other = path.join(dir, 'other.pub'); writeFileSync(other, generate().publicMinisign);
  assert.match(run('release', other, ...args('0.0.0').slice(2)).stderr, /другим ключом/);
  writeFileSync(path.join(dir, 'release.json'), readFileSync(path.join(dir, 'release.json'), 'utf8').replace(commit, 'd'.repeat(40)));
  assert.match(run(...args('0.0.0')).stderr, /неверна/);
  writeFileSync(path.join(dir, 'agent.mjs'), readFileSync(path.join(dir, 'agent.mjs'), 'utf8') + '\nevil()\n');
  assert.notEqual(run('agent', pub, path.join(dir, 'agent.mjs'), path.join(dir, 'agent.mjs.minisig')).status, 0);
});

test('скрипты обновления: синтаксис bash, только https, конфиг не исполняется, nginx не трогаем', () => {
  for (const f of ['deploy/update/hub-update.sh', 'deploy/update/install-hub-updater.sh', 'test/hub-update-e2e.sh']) execFileSync('bash', ['-n', path.join(root, f)]);
  const s = readFileSync(path.join(root, 'deploy/update/hub-update.sh'), 'utf8');
  const inst = readFileSync(path.join(root, 'deploy/update/install-hub-updater.sh'), 'utf8');
  assert.doesNotMatch(s, /^\s*(source|\.)\s+"?\$CONF/m, 'update.env разбирается построчно, а не через source');
  assert.match(s, /--proto "\$protos" --proto-redir "\$protos"/);
  assert.match(s, /SW_UPDATE_ALLOW_FILE:-0/, 'file:// включается только переменной окружения теста');
  assert.match(s, /--network none --read-only --cap-drop ALL/, 'проверка подписи в контейнере без сети');
  assert.match(s, /AUTO_UPDATE" != 1/);
  for (const text of [s, inst]) assert.doesNotMatch(text, /systemctl (reload|restart|stop) nginx|nginx -s/, 'host nginx не трогаем');
  assert.match(inst, /OnCalendar=\*-\*-\* \$at:00/);
  assert.match(inst, /--replace-key/);
});
