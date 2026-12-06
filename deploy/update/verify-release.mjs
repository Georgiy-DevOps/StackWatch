// Проверка подписанного релиза для самообновления хаба (deploy/update/hub-update.sh).
// Самодостаточный файл без импортов: копируется в /usr/local/lib/stackwatch-update и запускается
// в контейнере без сети, только для чтения, от nobody. Код тот же по смыслу, что lib/minisign.mjs
// (тест test/hub-update.test.mjs сверяет результат с подписью из deploy/release/release.mjs).
//
//   node verify-release.mjs release <pub> <release.json> <release.json.minisig> <мин. версия>
//       -> "X.Y.Z <commit> <версия агента> <sha256 агента>"; код 10 = версия не новее (обновлять нечего)
//   node verify-release.mjs agent <pub> <agent.mjs> <agent.mjs.minisig>
//       -> версия агента
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

const die = (msg, code = 1) => { console.error(msg); process.exit(code); };
const read = (file, max) => { if (statSync(file).size > max) die(`${file}: слишком большой файл.`); return readFileSync(file); };
const VERSION_RE = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
// Строго больше: равная версия = уже установлено, меньшая = попытка отката
const newer = (a, b) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };

function verifyMinisig(pubFile, data, sigFile) {
  const line = read(pubFile, 4096).toString().split(/\r?\n/).map(l => l.trim()).find(l => l && !l.startsWith('untrusted comment:'));
  const pb = Buffer.from(line ?? '', 'base64');
  if (pb.length !== 42 || pb.subarray(0, 2).toString() !== 'Ed') die('Некорректный публичный ключ.');
  const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pb.subarray(10)]), format: 'der', type: 'spki' });
  const L = read(sigFile, 4096).toString().split(/\r?\n/);
  if (L.length < 4 || !L[2].startsWith('trusted comment: ')) die('Некорректный файл подписи.');
  const sb = Buffer.from(L[1], 'base64');
  if (sb.length !== 74 || sb.subarray(0, 2).toString() !== 'ED') die('Некорректная подпись.');
  if (!sb.subarray(2, 10).equals(pb.subarray(2, 10))) die('Подпись сделана другим ключом.');
  const sig = sb.subarray(10);
  if (!verify(null, createHash('blake2b512').update(data).digest(), key, sig)) die('Подпись файла неверна.');
  const t = L[2].slice('trusted comment: '.length);
  if (!verify(null, Buffer.concat([sig, Buffer.from(t)]), key, Buffer.from(L[3], 'base64'))) die('Подпись комментария неверна.');
  return Object.fromEntries(t.split(/\s+/).map(p => p.split('=')).filter(p => p.length === 2));
}

const [mode, ...a] = process.argv.slice(2);
if (mode === 'release') {
  const [pub, file, sig, min] = a;
  if (!VERSION_RE.test(min ?? '')) die('Минимальная версия: X.Y.Z.');
  const raw = read(file, 64 * 1024);
  // Сначала подпись, потом JSON.parse: неподписанные данные не разбираем
  const t = verifyMinisig(pub, raw, sig);
  const m = JSON.parse(raw);
  if (t.file !== 'release.json' || t.version !== m.version || t.commit !== m.commit) die('trusted comment не совпадает с манифестом.');
  if (m.product !== 'stackwatch' || !VERSION_RE.test(m.version) || !/^[0-9a-f]{40}$/.test(m.commit) || !VERSION_RE.test(m.agent?.version ?? '') || !/^[0-9a-f]{64}$/.test(m.agent?.sha256 ?? '')) die('Некорректный манифест.');
  if (!newer(m.version, min)) { console.log(m.version); process.exit(m.version === min ? 10 : 11); }
  console.log(`${m.version} ${m.commit} ${m.agent.version} ${m.agent.sha256}`);
} else if (mode === 'agent') {
  const [pub, file, sig] = a;
  const src = read(file, 4 * 1024 * 1024);
  const t = verifyMinisig(pub, src, sig);
  if (t.file !== 'agent.mjs' || !VERSION_RE.test(t.version ?? '') || !src.toString().includes(`const VERSION = '${t.version}'`)) die('Подпись не для этого agent.mjs.');
  console.log(t.version);
} else die('Режимы: release | agent');
