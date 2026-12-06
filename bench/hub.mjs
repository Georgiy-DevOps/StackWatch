// Хаб для нагрузочного теста: отдельный процесс, временная база, только 127.0.0.1.
// Движок проверок включён (как в проде): он тоже делит event loop с приёмом пакетов.
// Внешние каналы выключены — стенд не ходит в сеть.
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { Store } from '../lib/store.mjs';

// В продукте жёсткий лимит — 100 проверок (lib/store.mjs). Чтобы измерить запас за ним,
// стенд снимает лимит ТОЛЬКО в этом процессе: первый вызов all() внутри add() (подсчёт)
// видит пустой список. Остальная логика add() не меняется. Рантайм хаба не затронут.
if (process.env.BENCH_UNCAPPED === '1') {
  const add = Store.prototype.add;
  Store.prototype.add = function (config) {
    const real = this.all; let first = true;
    this.all = function () { if (first) { first = false; return []; } return real.call(this); };
    try { return add.call(this, config); } finally { delete this.all; }
  };
}

const dataDir = process.env.BENCH_DATA_DIR || mkdtempSync(path.join(os.tmpdir(), 'stackwatch-bench-'));
const app = await createApp({
  host: '127.0.0.1', port: Number(process.env.BENCH_PORT ?? 0), dataDir,
  accessKey: process.env.BENCH_ACCESS_KEY, healthToken: process.env.BENCH_HEALTH_TOKEN,
  autoBackup: false, webhook: '', telegramActions: '0', cveSource: 'off', heartbeatUrl: '',
  // Корреляция по умолчанию включена в проде — оставляем, это часть цены записи результата
});
// Родитель читает эту строку: адрес, pid и каталог базы
console.log(`READY ${app.origin} ${process.pid} ${dataDir}`);
let stopping = false;
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, async () => {
  if (stopping) return; stopping = true;
  await app.close();
  if (!process.env.BENCH_DATA_DIR) rmSync(dataDir, { recursive: true, force: true });
  process.exit(0);
});
