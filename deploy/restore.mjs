import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdirSync, readdirSync, readFileSync, copyFileSync, chmodSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import { decrypt, parseIdentity } from '../lib/age.mjs';
import { untar } from '../lib/tar.mjs';
import { BACKUP_FILES } from '../lib/backups.mjs';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

export function restoreBackup(source, destination) {
  const input = path.resolve(source), output = path.resolve(destination);
  const manifest = JSON.parse(readFileSync(path.join(input, 'manifest.json'), 'utf8'));
  if (manifest.version !== 2 || !manifest.database_verified) throw Error('Неизвестный формат резервной копии.');
  if (existsSync(output) && readdirSync(output).length) throw Error('Каталог назначения должен быть пустым. Действующие данные не изменены.');
  const database = new DatabaseSync(path.join(input, 'pulsewatch.sqlite'), { readOnly: true });
  let orphanToken = false;
  try {
    if (database.prepare('PRAGMA quick_check').get().quick_check !== 'ok') throw Error('Ошибка целостности резервной копии.');
    const settings = database.prepare("SELECT value FROM settings WHERE key='notifications'").get();
    orphanToken = Boolean(settings) && JSON.parse(settings.value).token_cipher && !existsSync(path.join(input, 'secrets.key'));
    // Старые копии всегда содержали ключ: его отсутствие там — повреждение. В открытой копии
    // нового формата ключа нет намеренно (secrets_included: false).
    if (orphanToken && manifest.secrets_included !== false) throw Error('В копии нет ключа шифрования Telegram.');
  } finally { database.close(); }
  mkdirSync(output, { recursive: true, mode: 0o700 });
  for (const name of ['pulsewatch.sqlite','secrets.key','health.key','runtime-settings.json']) if (existsSync(path.join(input,name))) { copyFileSync(path.join(input,name), path.join(output,name)); chmodSync(path.join(output,name), 0o600); }
  if (orphanToken) {
    // Шифротекст без ключа бесполезен и не даст хабу стартовать: убираем его и выключаем Telegram
    const db = new DatabaseSync(path.join(output, 'pulsewatch.sqlite'));
    try {
      const s = JSON.parse(db.prepare("SELECT value FROM settings WHERE key='notifications'").get().value);
      delete s.token_cipher; s.enabled = false;
      db.prepare("UPDATE settings SET value=? WHERE key='notifications'").run(JSON.stringify(s));
    } finally { db.close(); }
    console.warn('Копия без секретов: токен Telegram введите заново в панели, ACCESS_KEY и HEALTH_TOKEN — из вашего .env.');
  }
  return output;
}
// Зашифрованная копия (.tar.age): расшифровка ключом age во временный каталог 0700, затем
// те же проверки, что и для открытой копии. Временные файлы удаляются в любом случае.
export function restoreEncrypted(file, identityFile, destination) {
  const identity = parseIdentity(readFileSync(identityFile, 'utf8'));
  const files = untar(decrypt(readFileSync(file), identity), BACKUP_FILES);
  const temp = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-restore-'));
  try {
    for (const [name, data] of files) writeFileSync(path.join(temp, name), data, { mode: 0o600 });
    return restoreBackup(temp, destination);
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const args = process.argv.slice(2), i = args.indexOf('--identity');
    const identity = i >= 0 ? args.splice(i, 2)[1] : null;
    if (args.length !== 2) throw Error('Использование: node deploy/restore.mjs [--identity ключ-age.txt] <копия: каталог или .tar.age> <новый-пустой-каталог-данных>');
    if (args[0].endsWith('.age')) { if (!identity) throw Error('Для .tar.age укажите --identity с ключом age.'); restoreEncrypted(args[0], identity, args[1]); }
    else restoreBackup(args[0], args[1]);
    console.log('Копия проверена и восстановлена. Укажите новый каталог в DATA_DIR.');
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
