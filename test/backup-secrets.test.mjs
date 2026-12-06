// Открытые копии больше не хранят секреты рядом с шифротекстом; включение age зачищает старые.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readdirSync, readFileSync, existsSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../lib/store.mjs';
import { NotificationSettings } from '../lib/notifications.mjs';
import { Backups } from '../lib/backups.mjs';
import { generateIdentity } from '../lib/age.mjs';
import { drill } from '../deploy/restore-drill.mjs';

test('открытая копия без ключей; после включения age старые открытые каталоги удаляются', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-baksec-')), dataDir = path.join(dir, 'data');
  mkdirSync(dataDir);
  const store = new Store(path.join(dataDir, 'pulsewatch.sqlite'));
  t.after(() => { store.close(); rmSync(dir, { recursive: true, force: true }); });
  new NotificationSettings(store, dataDir).save({ enabled: true, chat_id: '42', token: '12345:veryLongTelegramBotTokenValue000' });
  const runtimeConfig = { ACCESS_KEY: 'plain-access-key-123456', HEALTH_TOKEN: 'health-token-abcdefghijklmnop', ALERT_WEBHOOK_URL: 'https://hooks.example/T0/B0/secret', ALERT_WEBHOOK_TOKEN: '', RETENTION_DAYS: 7 };
  const plain = new Backups(store, dataDir, { runtimeConfig });
  await plain.create();
  const name = plain.status().name, folder = path.join(dataDir, 'backups', name);
  assert.deepEqual(readdirSync(folder).filter(n => !/-(wal|shm)$/.test(n)).sort(), ['manifest.json', 'pulsewatch.sqlite', 'runtime-settings.json']);
  const text = readFileSync(path.join(folder, 'runtime-settings.json'), 'utf8');
  for (const secret of ['plain-access-key', 'health-token', 'hooks.example']) assert.ok(!text.includes(secret), secret);
  assert.equal(JSON.parse(readFileSync(path.join(folder, 'manifest.json'), 'utf8')).secrets_included, false);
  // Учения на открытой копии проходят: хаб стартует, Telegram выключен до ввода токена
  const result = await drill(path.join(dataDir, 'backups'));
  assert.equal(result.ok, true);

  const id = generateIdentity();
  const enc = new Backups(store, dataDir, { runtimeConfig, recipients: id.recipient });
  await enc.create();
  const left = readdirSync(path.join(dataDir, 'backups'));
  assert.equal(left.length, 1); assert.match(left[0], /\.tar\.age$/);
  assert.ok(!existsSync(folder));
});
