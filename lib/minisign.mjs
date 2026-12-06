// Подписи релизов агента в формате minisign (Ed25519 + BLAKE2b-512, алгоритм «ED»).
// Совместимо с `minisign -V`, но без внешних зависимостей: всё на node:crypto.
//
// Зачем: агент ставится на весь парк с правами на чтение журнала и /proc. Подмена agent.mjs
// на хабе/по пути = выполнение кода на всех хостах (supply-chain). Подпись делается ключом,
// которого нет на хабе, а хост проверяет её публичным ключом, закреплённым при первой установке.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';

const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const b64 = buf => Buffer.from(buf).toString('base64');
const blake = data => createHash('blake2b512').update(data).digest();

export function rawPublicKey(k) { return (k?.type === 'public' ? k : createPublicKey(k)).export({ type: 'spki', format: 'der' }).subarray(-32); }
export function keyId(raw) { return createHash('sha256').update(raw).digest().subarray(0, 8); }

export function generate() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = rawPublicKey(publicKey), id = keyId(raw);
  return {
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicMinisign: `untrusted comment: minisign public key ${Buffer.from(id).reverse().toString('hex').toUpperCase()}\n${b64(Buffer.concat([Buffer.from('Ed'), id, raw]))}\n`
  };
}

export function parsePublicKey(text) {
  const line = String(text).split(/\r?\n/).map(l => l.trim()).find(l => l && !l.startsWith('untrusted comment:'));
  const bin = Buffer.from(line ?? '', 'base64');
  if (bin.length !== 42 || bin.subarray(0, 2).toString() !== 'Ed') throw Error('Некорректный публичный ключ minisign.');
  return { id: bin.subarray(2, 10), key: createPublicKey({ key: Buffer.concat([SPKI_ED25519, bin.subarray(10)]), format: 'der', type: 'spki' }) };
}

// trusted — подписанный комментарий: в нём имя файла и версия (защита от подмены и отката)
export function signFile(privatePem, data, trusted) {
  if (/[\r\n]/.test(trusted)) throw Error('trusted comment: одна строка.');
  const priv = createPrivateKey(privatePem), id = keyId(rawPublicKey(priv));
  const sig = sign(null, blake(data), priv);
  const global = sign(null, Buffer.concat([sig, Buffer.from(trusted)]), priv);
  return `untrusted comment: signature from StackWatch release key\n${b64(Buffer.concat([Buffer.from('ED'), id, sig]))}\ntrusted comment: ${trusted}\n${b64(global)}\n`;
}

export function verifyFile(publicText, data, signatureText) {
  const pub = parsePublicKey(publicText);
  const lines = String(signatureText).split(/\r?\n/);
  if (lines.length < 4 || !lines[2].startsWith('trusted comment: ')) throw Error('Некорректный файл подписи.');
  const bin = Buffer.from(lines[1], 'base64');
  if (bin.length !== 74) throw Error('Некорректная подпись.');
  const alg = bin.subarray(0, 2).toString();
  if (alg !== 'ED' && alg !== 'Ed') throw Error('Неизвестный алгоритм подписи.');
  if (!bin.subarray(2, 10).equals(pub.id)) throw Error('Подпись сделана другим ключом.');
  const sig = bin.subarray(10);
  if (!verify(null, alg === 'ED' ? blake(data) : data, pub.key, sig)) throw Error('Подпись файла неверна.');
  const trusted = lines[2].slice('trusted comment: '.length);
  if (!verify(null, Buffer.concat([sig, Buffer.from(trusted)]), pub.key, Buffer.from(lines[3], 'base64'))) throw Error('Подпись комментария неверна.');
  return trusted;
}

export const parseTrusted = t => Object.fromEntries(String(t).split(/\s+/).map(p => p.split('=')).filter(p => p.length === 2));
export const newerOrEqual = (a, b) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return true; };
