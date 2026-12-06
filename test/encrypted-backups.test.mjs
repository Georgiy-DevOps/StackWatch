import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { AgeEncryptor, decrypt, generateIdentity, parseIdentity, parseRecipient, bech32Decode } from '../lib/age.mjs';
import { restoreEncrypted } from '../deploy/restore.mjs';
import { drill } from '../deploy/restore-drill.mjs';
import { untar } from '../lib/tar.mjs';

let hasAge = true;
try { execFileSync('age', ['--version']); } catch { hasAge = false; }
const enc = (recipients, data) => { const parts = []; const e = new AgeEncryptor(recipients.map(parseRecipient), b => parts.push(Buffer.from(b))); e.update(data); e.final(); return Buffer.concat(parts); };

test('age: шифрование/расшифровка, обрезка, подмена, чужой ключ', () => {
  const a = generateIdentity(), b = generateIdentity();
  for (const size of [0, 1, 65536, 65537, 140000]) {
    const data = Buffer.alloc(size, size % 251);
    assert.ok(decrypt(enc([a.recipient], data), parseIdentity(a.identity)).equals(data));
  }
  const file = enc([a.recipient, b.recipient], Buffer.alloc(100000, 1));
  assert.ok(decrypt(file, parseIdentity(b.identity)).length === 100000, 'второй получатель тоже расшифровывает');
  assert.throws(() => decrypt(file, parseIdentity(generateIdentity().identity)), /не подходит/);
  // Обрезка файла по границе блока ловится флагом последнего блока
  assert.throws(() => decrypt(file.subarray(0, file.length - 34480), parseIdentity(a.identity)));
  const flipped = Buffer.from(file); flipped[flipped.length - 5] ^= 1;
  assert.throws(() => decrypt(flipped, parseIdentity(a.identity)));
  assert.throws(() => bech32Decode(a.recipient.slice(0, -1) + (a.recipient.at(-1) === 'q' ? 'p' : 'q')), /контрольная/);
});

test('age: совместимость с утилитой age', { skip: !hasAge && 'нет age' }, t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-age-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const id = generateIdentity(); writeFileSync(path.join(dir, 'k.txt'), `${id.identity}\n`);
  const data = Buffer.alloc(150000, 3);
  writeFileSync(path.join(dir, 'x.age'), enc([id.recipient], data));
  assert.ok(execFileSync('age', ['-d', '-i', path.join(dir, 'k.txt'), path.join(dir, 'x.age')]).equals(data));
  writeFileSync(path.join(dir, 'p.bin'), data);
  execFileSync('age', ['-r', id.recipient, '-o', path.join(dir, 'p.age'), path.join(dir, 'p.bin')]);
  assert.ok(decrypt(readFileSync(path.join(dir, 'p.age')), parseIdentity(id.identity)).equals(data));
});

test('tar: отклоняет неожиданные имена (path traversal)', () => {
  const h = Buffer.alloc(1536); h.write('../etc/passwd', 0); h.write('0', 156); h.write('00000000000\0', 124); h.write('ustar\u000000', 257);
  h.write('        ', 148); let sum = 0; for (let i = 0; i < 512; i++) sum += h[i]; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  assert.throws(() => untar(h, ['pulsewatch.sqlite']), /неожиданная/);
});

test('зашифрованные копии: нет открытых секретов на диске, восстановление и учения', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-encbak-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const id = generateIdentity(); const keyFile = path.join(dir, 'key.txt'); writeFileSync(keyFile, `${id.identity}\n`);
  const backupDir = path.join(dir, 'backups');
  const accessKey = 'very-secret-access-key-123';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: path.join(dir, 'data'), accessKey, startEngine: false, backupDir, backupRecipients: id.recipient });
  app.store.add({ name: 'db', kind: 'http', target: 'https://example.com', interval_seconds: 60, timeout_ms: 5000, environment: 'prod', enabled: true });
  const status = await app.backups.create();
  await app.close();
  assert.equal(status.encrypted, true);
  const files = readdirSync(backupDir);
  assert.equal(files.length, 1); assert.match(files[0], /\.tar\.age$/);
  // ACCESS_KEY из runtime-settings.json не лежит открыто
  assert.ok(!readFileSync(path.join(backupDir, files[0])).includes(accessKey));
  const out = path.join(dir, 'restored');
  restoreEncrypted(path.join(backupDir, files[0]), keyFile, out);
  assert.equal(JSON.parse(readFileSync(path.join(out, 'runtime-settings.json'), 'utf8')).ACCESS_KEY, accessKey);
  const wrong = path.join(dir, 'wrong.txt'); writeFileSync(wrong, generateIdentity().identity);
  assert.throws(() => restoreEncrypted(path.join(backupDir, files[0]), wrong, path.join(dir, 'r2')), /не подходит/);
  assert.ok(!existsSync(path.join(dir, 'r2')));
  const result = await drill(backupDir, { identity: keyFile, maxAgeHours: 1 });
  assert.equal(result.ok, true); assert.equal(result.monitors, 1);
  await assert.rejects(drill(backupDir, { identity: keyFile, maxAgeHours: 1, now: Date.now() + 7200000 }), /Свежей копии нет/);
});
