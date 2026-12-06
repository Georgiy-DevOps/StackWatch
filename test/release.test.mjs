// Релиз в CI: keygen -> манифест -> подпись -> проверка ключом из репозитория (как это делает хаб)
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkAgent, buildManifest, signRelease, verifyReleaseDir } from '../deploy/release/release.mjs';
import { generate } from '../lib/minisign.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const commit = 'a'.repeat(40);
const tmp = t => { const d = mkdtempSync(path.join(os.tmpdir(), 'sw-release-')); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };

test('keygen.mjs: отдельный файл, ключ совместим с подписью релиза, повторно не перезаписывает', t => {
  const dir = path.join(tmp(t), 'keys');
  const out = execFileSync(process.execPath, [path.join(root, 'deploy/release/keygen.mjs'), dir]).toString();
  const pub = readFileSync(path.join(dir, 'stackwatch-release.pub'), 'utf8'), key = readFileSync(path.join(dir, 'stackwatch-release.key'), 'utf8');
  assert.match(pub.split('\n')[1], /^RW[A-Za-z0-9+/]{54}$/);
  assert.ok(out.includes(pub.split('\n')[1]), 'публичный ключ печатается для копирования');
  assert.ok(!out.includes('PRIVATE KEY'), 'закрытый ключ не печатается');
  if (process.platform !== 'win32') assert.equal(statSync(path.join(dir, 'stackwatch-release.key')).mode & 0o077, 0);
  assert.throws(() => execFileSync(process.execPath, [path.join(root, 'deploy/release/keygen.mjs'), dir], { stdio: 'pipe' }), /уже есть|Command failed/);
  assert.throws(() => execFileSync(process.execPath, [path.join(root, 'deploy/release/keygen.mjs'), root], { stdio: 'pipe' }));
  assert.equal(existsSync(path.join(root, 'stackwatch-release.key')), false);
});

test('релиз: манифест, подпись, проверка; подмена и чужой ключ не проходят', t => {
  const keys = path.join(tmp(t), 'k');
  execFileSync(process.execPath, [path.join(root, 'deploy/release/keygen.mjs'), keys]);
  const key = readFileSync(path.join(keys, 'stackwatch-release.key'), 'utf8'), pub = readFileSync(path.join(keys, 'stackwatch-release.pub'), 'utf8');
  const dir = tmp(t);
  const m = buildManifest('2.5.0', commit, dir);
  assert.equal(m.agent.version, /const VERSION = '([\d.]+)'/.exec(readFileSync(path.join(root, 'agent.mjs'), 'utf8'))[1]);
  signRelease(key, dir);
  assert.deepEqual(verifyReleaseDir(dir, pub, { version: '2.5.0', commit }), { version: '2.5.0', commit, agent: m.agent.version });
  assert.throws(() => verifyReleaseDir(dir, pub, { version: '2.6.0' }), /ожидалась/);
  assert.throws(() => verifyReleaseDir(dir, pub, { commit: 'b'.repeat(40) }), /коммита/);
  assert.throws(() => verifyReleaseDir(dir, generate().publicMinisign), /другим ключом/);
  // Подмена коммита в манифесте (направить хаб на чужой коммит) ломает подпись
  const json = readFileSync(path.join(dir, 'release.json'), 'utf8');
  writeFileSync(path.join(dir, 'release.json'), json.replace(commit, 'b'.repeat(40)));
  assert.throws(() => verifyReleaseDir(dir, pub), /неверна/);
  writeFileSync(path.join(dir, 'release.json'), json);
  writeFileSync(path.join(dir, 'agent.mjs'), readFileSync(path.join(dir, 'agent.mjs'), 'utf8') + '\nevil()\n');
  assert.throws(() => verifyReleaseDir(dir, pub), /не совпадает с манифестом/);
  assert.throws(() => buildManifest('v1.0.0', commit, tmp(t)), /X\.Y\.Z/);
  assert.throws(() => buildManifest('1.0.0', 'main', tmp(t)), /SHA/);
});

test('check-agent: изменённый агент без повышения VERSION и откат версии — отказ', () => {
  const a = v => Buffer.from(`const VERSION = '${v}';\n`);
  assert.match(checkAgent(a('2.4.0'), null), /первый/);
  assert.match(checkAgent(a('2.4.0'), a('2.4.0')), /не менялся/);
  assert.match(checkAgent(a('2.5.0'), a('2.4.0')), /2\.4\.0 -> 2\.5\.0/);
  assert.throws(() => checkAgent(Buffer.from("const VERSION = '2.4.0';\n// fix\n"), a('2.4.0')), /Повысьте VERSION/);
  assert.throws(() => checkAgent(a('2.3.0'), a('2.4.0')), /не больше/);
});

test('release.yml: actions по SHA, секрет только в окружении release, без ${{ }} в run', () => {
  const y = readFileSync(path.join(root, '.github/workflows/release.yml'), 'utf8');
  for (const [, ref] of y.matchAll(/uses:\s*(\S+)/g)) assert.match(ref, /@[0-9a-f]{40}$/, ref);
  assert.equal((y.match(/secrets\.MINISIGN_SECRET_KEY/g) ?? []).length, 1);
  assert.match(y.split('\n  sign:')[1], /environment: release/);
  assert.doesNotMatch(y.split('\n  sign:')[0], /secrets\./, 'job check не видит секретов');
  for (const block of y.split(/\n\s+run: \|?/).slice(1)) assert.doesNotMatch(block.split(/\n\s+- /)[0], /\$\{\{/);
});
