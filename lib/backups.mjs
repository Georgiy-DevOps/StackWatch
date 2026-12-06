import { backup, DatabaseSync } from 'node:sqlite';
import { mkdirSync, copyFileSync, chmodSync, readdirSync, writeFileSync, rmSync, existsSync, openSync, writeSync, closeSync, fsyncSync, readFileSync, renameSync } from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { AgeEncryptor, decryptPayload, parseRecipient } from './age.mjs';
import { tarStream } from './tar.mjs';

export const BACKUP_FILES = ['pulsewatch.sqlite', 'secrets.key', 'health.key', 'runtime-settings.json', 'manifest.json'];
const NAME_RE = /^backup-\d{4}-\d{2}-\d{2}T[\d-]+Z-[a-f0-9]{8}$/;
// Секреты процесса из runtime-settings.json. В открытой (незашифрованной) копии их нет:
// копия диска с бэкапами не должна давать вход в хаб. Значения есть в .env — восстанавливаются оттуда.
export const RUNTIME_SECRETS = ['ACCESS_KEY', 'HEALTH_TOKEN', 'ALERT_WEBHOOK_TOKEN', 'ALERT_WEBHOOK_URL'];
export function redactRuntime(config) {
  const out = { ...config }, redacted = [];
  for (const k of RUNTIME_SECRETS) if (out[k]) { out[k] = null; redacted.push(k); }
  return { ...out, redacted };
}

// Шифрование копии целиком (age): на хабе только публичный ключ, расшифровать может лишь
// владелец ключа. Сразу после записи читаем файл обратно и сверяем хэш — битая копия
// обнаруживается сейчас, а не в день аварии.
export function encryptFolder(folder, target, recipients) {
  const files = BACKUP_FILES.map(n => path.join(folder, n)).filter(f => existsSync(f));
  const temp = `${target}.tmp`, fd = openSync(temp, 'wx', 0o600), plain = createHash('sha256');
  let enc;
  try {
    enc = new AgeEncryptor(recipients, chunk => writeSync(fd, chunk));
    for (const piece of tarStream(files)) { plain.update(piece); enc.update(piece); }
    enc.final(); fsyncSync(fd);
  } finally { closeSync(fd); }
  // Заголовок заканчивается строкой «--- <mac>\n», за ней — поток данных
  const file = readFileSync(temp), macLine = file.indexOf('\n---') + 1;
  const restored = decryptPayload(enc.fileKey, file.subarray(file.indexOf(10, macLine) + 1));
  if (createHash('sha256').update(restored).digest('hex') !== plain.digest('hex')) { rmSync(temp, { force: true }); throw Error('Encrypted backup verification failed'); }
  renameSync(temp, target);
  return target;
}

export class Backups {
  constructor(store, dataDir, { directory = path.join(dataDir, 'backups'), hours = 24, keep = 7, runtimeConfig = {}, recipients = [] } = {}) {
    // BACKUP_AGE_RECIPIENTS: age1…, через запятую (например, ваш ключ + офлайн-ключ в сейфе)
    this.recipients = (Array.isArray(recipients) ? recipients : String(recipients).split(',')).map(r => r.trim()).filter(Boolean).map(parseRecipient);
    this.store = store; this.dataDir = dataDir; this.directory = path.resolve(directory); this.hours = hours; this.keep = keep; this.runtimeConfig = runtimeConfig; this.active = null;
  }
  status() { return { ...this.store.setting('backup_status', { last_success: null, error: null }), running: Boolean(this.active), interval_hours: this.hours, keep: this.keep, encrypted: this.recipients.length > 0, secrets_included: this.recipients.length > 0 }; }
  tick(now = Date.now()) { const last = this.status(); if (!this.active && now - (last.last_attempt ?? 0) > (last.error ? 300000 : this.hours * 3600000)) this.create().catch(() => {}); }
  create() {
    if (this.active) return this.active;
    this.active = this.perform().finally(() => { this.active = null; }); return this.active;
  }
  async perform() {
    const last = this.status(), now = Date.now();
    this.store.setSetting('backup_status', { ...last, running: false, last_attempt: now });
    const name = `backup-${new Date(now).toISOString().replace(/[:.]/g, '-')}-${randomUUID().slice(0, 8)}`;
    const folder = path.join(this.directory, name);
    try {
      mkdirSync(this.directory, { recursive: true, mode: 0o700 });
      mkdirSync(folder, { mode: 0o700 });
      const dbFile = path.join(folder, 'pulsewatch.sqlite');
      await backup(this.store.db, dbFile); chmodSync(dbFile, 0o600);
      const verify = new DatabaseSync(dbFile, { readOnly: true });
      try { if (verify.prepare('PRAGMA quick_check').get().quick_check !== 'ok') throw Error('Database verification failed'); } finally { verify.close(); }
      // Ключи и секреты процесса — только в зашифрованную копию. Раньше открытая копия хранила
      // secrets.key рядом с шифротекстом токена Telegram и ACCESS_KEY открытым текстом:
      // кто прочитал диск с копиями, тот получил админку и токен бота.
      const encrypted = this.recipients.length > 0;
      if (encrypted) {
        const key = path.join(this.dataDir, 'secrets.key');
        if (existsSync(key)) { copyFileSync(key, path.join(folder, 'secrets.key')); chmodSync(path.join(folder, 'secrets.key'), 0o600); }
        const healthKey = path.join(this.dataDir, 'health.key');
        if (existsSync(healthKey)) { copyFileSync(healthKey, path.join(folder, 'health.key')); chmodSync(path.join(folder, 'health.key'), 0o600); }
      }
      writeFileSync(path.join(folder, 'runtime-settings.json'), JSON.stringify(encrypted ? this.runtimeConfig : redactRuntime(this.runtimeConfig), null, 2), { mode: 0o600 });
      writeFileSync(path.join(folder, 'manifest.json'), JSON.stringify({ version: 2, created_at: new Date(now).toISOString(), database_verified: true, encrypted, secrets_included: encrypted }), { mode: 0o600 });
      let stored = name;
      if (this.recipients.length) {
        encryptFolder(folder, path.join(this.directory, `${name}.tar.age`), this.recipients);
        // Открытая копия с ACCESS_KEY и секретами не остаётся на диске
        rmSync(folder, { recursive: true }); stored = `${name}.tar.age`;
      }
      this.store.setSetting('backup_status', { last_attempt: now, last_success: now, name: stored, error: null });
      // Ротация: и открытые каталоги, и зашифрованные .tar.age — только наши имена прямо в корне копий
      const owned = readdirSync(this.directory, { withFileTypes: true })
        .filter(e => (e.isDirectory() && NAME_RE.test(e.name) && existsSync(path.join(this.directory, e.name, 'manifest.json'))) || (e.isFile() && NAME_RE.test(e.name.replace(/\.tar\.age$/, '')) && e.name.endsWith('.tar.age')))
        .map(e => e.name).sort().reverse();
      // После первой зашифрованной копии старые открытые каталоги (с секретами внутри) не ждут ротации
      const expired = this.recipients.length ? owned.filter(n => !n.endsWith('.tar.age')) : [];
      for (const old of new Set([...owned.slice(this.keep), ...expired])) {
        const target = path.resolve(this.directory, old);
        if (path.dirname(target) !== this.directory) continue;
        if (old.endsWith('.tar.age')) rmSync(target);
        else if (existsSync(path.join(target, 'manifest.json'))) rmSync(target, { recursive: true });
      }
      return this.status();
    } catch {
      if (path.dirname(path.resolve(folder)) === this.directory && !existsSync(path.join(folder, 'manifest.json'))) { try { rmSync(folder, { recursive: true, force: true }); } catch { /* Leave inaccessible partial data for the administrator. */ } }
      this.store.setSetting('backup_status', { ...last, running: false, last_attempt: now, error: 'Резервная копия не создана. Проверьте доступ и свободное место.' });
      throw Error('Backup failed');
    }
  }
}
