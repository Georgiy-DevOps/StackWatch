// Сборка и подпись релиза StackWatch в CI (.github/workflows/release.yml, docs/releases.md).
//
// Релиз = git-тег vX.Y.Z на коммите из main. Что публикуется:
//   agent.mjs              — код агента (раздаёт хаб, ставят и обновляют хосты)
//   agent.mjs.minisig      — подпись агента: trusted comment "file=agent.mjs version=<версия агента>"
//   release.json           — манифест: версия релиза, коммит, SHA-256 агента
//   release.json.minisig   — подпись манифеста: "file=release.json version=<X.Y.Z> commit=<sha>"
// Хаб обновляется только на коммит, указанный в подписанном манифесте; агенты — только на подписанный agent.mjs.
//
//   node deploy/release/release.mjs check-agent <agent.mjs прошлого релиза | none>
//   node deploy/release/release.mjs manifest <X.Y.Z> <commit> <каталог>
//   node deploy/release/release.mjs sign <файл ключа> <каталог>
//   node deploy/release/release.mjs verify <каталог> [X.Y.Z] [commit]
import { readFileSync, writeFileSync, copyFileSync, mkdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { signFile, verifyFile, parseTrusted, newerOrEqual } from '../../lib/minisign.mjs';
import { paths, agentVersion } from './sign.mjs';

const VERSION_RE = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const sha256 = buf => createHash('sha256').update(buf).digest('hex');
const newer = (a, b) => a !== b && newerOrEqual(a, b);

// Изменённый agent.mjs без повышения VERSION не дошёл бы до хостов (они сравнивают версии) —
// а откат версии агент-апдейтер отклонит. Ловим обе ошибки до подписи.
export function checkAgent(current, previous) {
  const cur = agentVersion(current.toString());
  if (!previous) return `первый релиз, агент ${cur}`;
  const prev = agentVersion(previous.toString());
  if (sha256(current) === sha256(previous)) {
    if (cur !== prev) throw Error('Код агента тот же, а VERSION другая — так не бывает, проверьте сборку.');
    return `агент не менялся (${cur})`;
  }
  if (!newer(cur, prev)) throw Error(`agent.mjs изменён, но VERSION ${cur} не больше прошлого релиза ${prev}. Повысьте VERSION в agent.mjs.`);
  return `агент ${prev} -> ${cur}`;
}

export function buildManifest(version, commit, dir, agentFile = paths.agent) {
  if (!VERSION_RE.test(version)) throw Error(`Версия релиза: X.Y.Z, получено «${version}».`);
  if (!COMMIT_RE.test(commit)) throw Error('commit: полный SHA (40 hex).');
  mkdirSync(dir, { recursive: true });
  const agent = readFileSync(agentFile);
  copyFileSync(agentFile, path.join(dir, 'agent.mjs'));
  const manifest = { schema: 1, product: 'stackwatch', version, commit, agent: { file: 'agent.mjs', version: agentVersion(agent.toString()), sha256: sha256(agent), size: agent.length } };
  writeFileSync(path.join(dir, 'release.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

export function signRelease(privatePem, dir, now = Date.now()) {
  const ts = Math.floor(now / 1000);
  const manifest = JSON.parse(readFileSync(path.join(dir, 'release.json'), 'utf8'));
  const agent = readFileSync(path.join(dir, 'agent.mjs'));
  writeFileSync(path.join(dir, 'agent.mjs.minisig'), signFile(privatePem, agent, `file=agent.mjs version=${agentVersion(agent.toString())} timestamp=${ts}`));
  writeFileSync(path.join(dir, 'release.json.minisig'), signFile(privatePem, readFileSync(path.join(dir, 'release.json')), `file=release.json version=${manifest.version} commit=${manifest.commit} timestamp=${ts}`));
}

// Та же проверка, что сделает хаб: подпись ключом из репозитория + согласованность всех полей
export function verifyReleaseDir(dir, publicText, expect = {}) {
  const raw = readFileSync(path.join(dir, 'release.json'));
  const t = parseTrusted(verifyFile(publicText, raw, readFileSync(path.join(dir, 'release.json.minisig'), 'utf8')));
  const m = JSON.parse(raw);
  if (t.file !== 'release.json' || t.version !== m.version || t.commit !== m.commit) throw Error('trusted comment манифеста не совпадает с содержимым.');
  if (m.product !== 'stackwatch' || !VERSION_RE.test(m.version) || !COMMIT_RE.test(m.commit)) throw Error('Некорректный манифест.');
  if (expect.version && m.version !== expect.version) throw Error(`Манифест для ${m.version}, ожидалась ${expect.version}.`);
  if (expect.commit && m.commit !== expect.commit) throw Error('Манифест для другого коммита.');
  const agent = readFileSync(path.join(dir, 'agent.mjs'));
  if (sha256(agent) !== m.agent.sha256) throw Error('agent.mjs не совпадает с манифестом.');
  const a = parseTrusted(verifyFile(publicText, agent, readFileSync(path.join(dir, 'agent.mjs.minisig'), 'utf8')));
  if (a.file !== 'agent.mjs' || a.version !== m.agent.version || a.version !== agentVersion(agent.toString())) throw Error('Подпись агента не для этой версии.');
  return { version: m.version, commit: m.commit, agent: a.version };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const [cmd, ...args] = process.argv.slice(2);
  try {
    if (cmd === 'check-agent') {
      const prev = args[0] && args[0] !== 'none' ? readFileSync(args[0]) : null;
      console.log(checkAgent(readFileSync(paths.agent), prev));
    } else if (cmd === 'manifest') {
      console.log(JSON.stringify(buildManifest(args[0], args[1], path.resolve(args[2] ?? 'dist'))));
    } else if (cmd === 'sign') {
      if (!args[0] || !args[1]) throw Error('sign <файл ключа> <каталог>');
      signRelease(readFileSync(args[0], 'utf8'), path.resolve(args[1]));
      console.log('Подписано.');
    } else if (cmd === 'verify') {
      if (!existsSync(paths.pub)) throw Error(`Нет ${path.relative(process.cwd(), paths.pub)}: закоммитьте публичный ключ (docs/releases.md).`);
      console.log('Релиз проверен:', verifyReleaseDir(path.resolve(args[0] ?? 'dist'), readFileSync(paths.pub, 'utf8'), { version: args[1], commit: args[2] }));
    } else throw Error('Команды: check-agent | manifest | sign | verify');
  } catch (e) { console.error(e.message); process.exit(1); }
}
