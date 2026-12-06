// Стенд для E2E: настоящий хаб на временной базе, только 127.0.0.1.
// Движок проверок выключен — тесты сами шлют подписанные пакеты push-агентов,
// поэтому результат не зависит от сети CI и таймингов фоновых проверок.
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { ACCESS_KEY, PORT } from './env.mjs';

const dataDir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-e2e-'));
const app = await createApp({
  host: '127.0.0.1', port: PORT, dataDir, accessKey: ACCESS_KEY,
  startEngine: false, autoBackup: false,
  // Без корреляции: несколько тестовых инцидентов подряд не должны склеиваться в «массовый сбой»
  correlationStorm: 0,
  // Внешние каналы отключены: стенд не ходит в сеть
  webhook: '', telegramActions: '0', cveSource: 'off', heartbeatUrl: ''
});
console.log(`E2E hub on ${app.origin}`);
let stopping = false;
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, async () => {
  if (stopping) return; stopping = true;
  await app.close(); rmSync(dataDir, { recursive: true, force: true }); process.exit(0);
});
