// Учения по восстановлению: «копия есть» ≠ «копия восстанавливается».
// Запускать НЕ на хабе, а там, где лежит закрытый ключ age (машина наблюдателя, ноутбук):
//   node deploy/restore-drill.mjs --identity key.txt [--max-age-hours 26] <каталог-копий или файл>
// Берёт свежую копию, расшифровывает, восстанавливает во временный каталог, проверяет
// integrity_check и поднимает на ней сам StackWatch (без сети и проверок). Код выхода 0/1 —
// удобно для cron + алерта; итог печатается одной строкой JSON.
import { readdirSync, statSync, mkdtempSync, rmSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { restoreBackup, restoreEncrypted } from './restore.mjs';

export function latestBackup(source) {
  if (statSync(source).isFile()) return source;
  const names = readdirSync(source).filter(n => /^backup-\d{4}-\d{2}-\d{2}T[\d-]+Z-[a-f0-9]{8}(\.tar\.age)?$/.test(n)).sort();
  if (!names.length) throw Error('Копий не найдено.');
  return path.join(source, names.at(-1));
}

export async function drill(source, { identity, maxAgeHours = 0, now = Date.now() } = {}) {
  const started = Date.now(), file = latestBackup(source);
  const stamp = /backup-(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z/.exec(path.basename(file));
  const createdAt = stamp ? Date.parse(`${stamp[1]}T${stamp[2]}:${stamp[3]}:${stamp[4]}.${stamp[5]}Z`) : statSync(file).mtimeMs;
  const ageHours = (now - createdAt) / 3600000;
  if (maxAgeHours && ageHours > maxAgeHours) throw Error(`Свежей копии нет: последней ${ageHours.toFixed(1)} ч.`);
  const temp = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-drill-'));
  const data = path.join(temp, 'data');
  try {
    if (file.endsWith('.age')) { if (!identity) throw Error('Нужен --identity для зашифрованной копии.'); restoreEncrypted(file, identity, data); }
    else restoreBackup(file, data);
    const db = new DatabaseSync(path.join(data, 'pulsewatch.sqlite'), { readOnly: true });
    let monitors, checks;
    try {
      if (db.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw Error('integrity_check не прошёл.');
      monitors = db.prepare('SELECT count(*) n FROM monitors').get().n; checks = db.prepare('SELECT count(*) n FROM checks').get().n;
    } finally { db.close(); }
    // Последний шаг — сам сервер стартует на восстановленных данных (миграции схемы, чтение настроек)
    const { createApp } = await import('../server.mjs');
    const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: data, startEngine: false, autoBackup: false, accessKey: '' });
    try { if (app.store.all().length !== monitors) throw Error('Сервер видит другое число проверок.'); } finally { await app.close(); }
    return { ok: true, backup: path.basename(file), age_hours: Math.round(ageHours * 10) / 10, monitors, checks, duration_ms: Date.now() - started };
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const args = process.argv.slice(2), opt = name => { const i = args.indexOf(name); return i >= 0 ? args.splice(i, 2)[1] : undefined; };
  const identity = opt('--identity'), maxAgeHours = Number(opt('--max-age-hours') ?? 0);
  try {
    if (args.length !== 1) throw Error('Использование: node deploy/restore-drill.mjs --identity key.txt [--max-age-hours 26] <каталог-копий|файл>');
    console.log(JSON.stringify(await drill(args[0], { identity, maxAgeHours })));
  } catch (e) { console.log(JSON.stringify({ ok: false, error: e.message })); process.exitCode = 1; }
}
