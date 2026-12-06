// Минимальная реализация age v1 (https://age-encryption.org/v1), только получатель X25519.
// Без внешних зависимостей: X25519, HKDF, ChaCha20-Poly1305 и HMAC есть в node:crypto.
// Совместимо с утилитой `age`: `age -d -i key.txt backup.tar.age` расшифрует копию хаба.
//
// Хаб знает только ПУБЛИЧНЫЙ ключ (age1…): украденный сервер или диск с копиями не
// раскрывает ни базу, ни ACCESS_KEY/секреты из runtime-settings.json.
import { createCipheriv, createDecipheriv, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

const CHUNK = 65536, TAG = 16, INTRO = 'age-encryption.org/v1\n';
const b64 = buf => Buffer.from(buf).toString('base64').replace(/=+$/, '');
const unb64 = s => { if (!/^[A-Za-z0-9+/]*$/.test(s)) throw Error('age: некорректный base64'); return Buffer.from(s, 'base64'); };
const hkdf = (ikm, salt, info) => Buffer.from(hkdfSync('sha256', ikm, salt, info, 32));

// --- bech32 (BIP 173) для age1… и AGE-SECRET-KEY-1… ---
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(values) { let chk = 1; const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; for (const v of values) { const top = chk >> 25; chk = ((chk & 0x1ffffff) << 5) ^ v; for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= G[i]; } return chk; }
const hrpExpand = hrp => [...[...hrp].map(c => c.charCodeAt(0) >> 5), 0, ...[...hrp].map(c => c.charCodeAt(0) & 31)];
function convert(data, from, to, pad) { let acc = 0, bits = 0; const out = [], max = (1 << to) - 1; for (const v of data) { acc = (acc << from) | v; bits += from; while (bits >= to) { bits -= to; out.push((acc >> bits) & max); } } if (pad && bits) out.push((acc << (to - bits)) & max); else if (!pad && (bits >= from || ((acc << (to - bits)) & max))) throw Error('bech32: лишние биты'); return out; }
export function bech32Encode(hrp, bytes) { const data = convert(bytes, 8, 5, true); const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ 1; const chk = [0, 1, 2, 3, 4, 5].map(i => (mod >> (5 * (5 - i))) & 31); return `${hrp}1${[...data, ...chk].map(v => CHARSET[v]).join('')}`; }
export function bech32Decode(text) {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) throw Error('bech32: смешанный регистр');
  const s = text.toLowerCase(), pos = s.lastIndexOf('1');
  if (pos < 1 || s.length - pos < 7) throw Error('bech32: формат');
  const hrp = s.slice(0, pos), data = [...s.slice(pos + 1)].map(c => { const v = CHARSET.indexOf(c); if (v < 0) throw Error('bech32: символ'); return v; });
  if (polymod([...hrpExpand(hrp), ...data]) !== 1) throw Error('bech32: контрольная сумма');
  return { hrp, bytes: Buffer.from(convert(data.slice(0, -6), 5, 8, false)) };
}

// --- ключи X25519 ---
const pubFromRaw = raw => createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: raw.toString('base64url') }, format: 'jwk' });
const privFromRaw = raw => createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', d: raw.toString('base64url'), x: rawPub(raw).toString('base64url') }, format: 'jwk' });
function rawPub(rawPriv) {
  // Публичный ключ из закрытого: X25519(d, базовая точка 9)
  const base = Buffer.alloc(32); base[0] = 9;
  const k = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), rawPriv]), format: 'der', type: 'pkcs8' });
  return Buffer.from(createPublicKey(k).export({ format: 'jwk' }).x, 'base64url');
}
export function parseRecipient(text) { const { hrp, bytes } = bech32Decode(String(text).trim()); if (hrp !== 'age' || bytes.length !== 32) throw Error('Ожидается получатель age1…'); return bytes; }
export function parseIdentity(text) {
  const line = String(text).split(/\r?\n/).map(l => l.trim()).find(l => l.startsWith('AGE-SECRET-KEY-1'));
  if (!line) throw Error('В файле нет ключа AGE-SECRET-KEY-1…');
  const { hrp, bytes } = bech32Decode(line); if (hrp !== 'age-secret-key-' || bytes.length !== 32) throw Error('Некорректный ключ age.');
  return bytes;
}
export function generateIdentity() {
  const { privateKey } = generateKeyPairSync('x25519');
  const d = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url');
  return { identity: bech32Encode('age-secret-key-', d).toUpperCase(), recipient: bech32Encode('age', rawPub(d)) };
}

const aead = (key, nonce, data) => { const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG }); return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]); };
const open = (key, nonce, data) => { if (data.length < TAG) throw Error('age: обрезанный блок'); const d = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG }); d.setAuthTag(data.subarray(-TAG)); return Buffer.concat([d.update(data.subarray(0, -TAG)), d.final()]); };
const streamNonce = (counter, last) => { const n = Buffer.alloc(12); n.writeBigUInt64BE(BigInt(counter), 3); n[11] = last ? 1 : 0; return n; };
const wrapLines = s => { const out = []; for (let i = 0; i < s.length; i += 64) out.push(s.slice(i, i + 64)); if (!s.length || s.length % 64 === 0) out.push(''); return out.join('\n'); };

// Потоковое шифрование: write(buf) получает готовые байты файла; память — один блок 64 КБ.
export class AgeEncryptor {
  constructor(recipients, write) {
    if (!recipients.length) throw Error('age: нужен хотя бы один получатель');
    this.write = write; this.fileKey = randomBytes(16); this.counter = 0; this.buffer = Buffer.alloc(0);
    let header = INTRO;
    for (const recipient of recipients) {
      const eph = generateKeyPairSync('x25519'), share = Buffer.from(eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
      const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: pubFromRaw(recipient) });
      if (shared.every(b => b === 0)) throw Error('age: недопустимый ключ получателя');
      const wrapKey = hkdf(shared, Buffer.concat([share, recipient]), 'age-encryption.org/v1/X25519');
      header += `-> X25519 ${b64(share)}\n${wrapLines(b64(aead(wrapKey, Buffer.alloc(12), this.fileKey)))}\n`;
    }
    header += '---';
    const mac = createHmac('sha256', hkdf(this.fileKey, Buffer.alloc(0), 'header')).update(header).digest();
    const nonce = randomBytes(16);
    this.payloadKey = hkdf(this.fileKey, nonce, 'payload');
    write(Buffer.from(`${header} ${b64(mac)}\n`)); write(nonce);
  }
  update(data) {
    this.buffer = Buffer.concat([this.buffer, data]);
    // Последний блок держим до final(): у него особый флаг в nonce (защита от обрезки файла)
    while (this.buffer.length > CHUNK) { this.write(aead(this.payloadKey, streamNonce(this.counter++, false), this.buffer.subarray(0, CHUNK))); this.buffer = this.buffer.subarray(CHUNK); }
  }
  final() { this.write(aead(this.payloadKey, streamNonce(this.counter++, true), this.buffer)); this.buffer = Buffer.alloc(0); }
}

// Расшифровка целиком (для восстановления и проверки). identity — 32 байта закрытого ключа.
export function decrypt(file, identity) {
  const text = file.subarray(0, Math.min(file.length, 65536)).toString('latin1');
  const end = text.indexOf('\n---');
  if (!text.startsWith(INTRO) || end < 0) throw Error('Это не файл age v1.');
  const macLineEnd = text.indexOf('\n', end + 1);
  const header = text.slice(0, end + 4), macB64 = text.slice(end + 5, macLineEnd);
  const lines = header.slice(INTRO.length, -4).split('\n');
  const myPub = rawPub(identity), priv = privFromRaw(identity);
  let fileKey = null;
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith('-> ')) continue;
    const args = lines[i].slice(3).split(' ');
    let body = ''; while (i + 1 < lines.length && !lines[i + 1].startsWith('-> ')) { body += lines[++i]; }
    if (args[0] !== 'X25519' || args.length !== 2 || fileKey) continue;
    const share = unb64(args[1]);
    if (share.length !== 32) throw Error('age: некорректная строфа X25519');
    const shared = diffieHellman({ privateKey: priv, publicKey: pubFromRaw(share) });
    try { fileKey = open(hkdf(shared, Buffer.concat([share, myPub]), 'age-encryption.org/v1/X25519'), Buffer.alloc(12), unb64(body)); } catch { /* не наш получатель */ }
  }
  if (!fileKey) throw Error('Ключ не подходит к этой копии.');
  const mac = createHmac('sha256', hkdf(fileKey, Buffer.alloc(0), 'header')).update(header).digest();
  const given = unb64(macB64);
  if (given.length !== 32 || !timingSafeEqual(mac, given)) throw Error('age: заголовок повреждён или подменён.');
  return decryptPayload(fileKey, file.subarray(macLineEnd + 1));
}
export function decryptPayload(fileKey, payload) {
  const key = hkdf(fileKey, payload.subarray(0, 16), 'payload'), out = [];
  let offset = 16, counter = 0;
  while (true) {
    const size = Math.min(CHUNK + TAG, payload.length - offset);
    const last = offset + size >= payload.length;
    if (size < TAG) throw Error('age: файл обрезан.');
    out.push(open(key, streamNonce(counter++, last), payload.subarray(offset, offset + size)));
    offset += size;
    if (last) break;
  }
  return Buffer.concat(out);
}
