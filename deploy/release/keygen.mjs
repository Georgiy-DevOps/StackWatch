// Создание ключа подписи релизов StackWatch. Один файл без зависимостей: его можно скачать
// отдельно и запустить на своём компьютере (Windows/Linux/macOS), клонировать репозиторий не нужно.
//
//   node keygen.mjs                 # ключ в ~/Documents/StackWatch-keys (Windows) или ~/stackwatch-keys
//   node keygen.mjs <каталог>       # свой каталог
//
// Создаёт:
//   stackwatch-release.key — ЗАКРЫТЫЙ ключ (PEM, Ed25519). Он идёт в GitHub Secret и в офлайн-копию.
//   stackwatch-release.pub — публичный ключ в формате minisign (вторая строка — то, что коммитится в репозиторий).
// Ключ создаётся ОДИН раз и дальше не меняется: CI подписывает им каждый релиз сам.
import { generateKeyPairSync, createHash } from 'node:crypto';
import { writeFileSync, mkdirSync, existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const home = os.homedir();
const fallback = process.platform === 'win32' ? path.join(home, 'Documents', 'StackWatch-keys') : path.join(home, 'stackwatch-keys');
const dir = path.resolve(process.argv[2] ?? fallback);
const keyFile = path.join(dir, 'stackwatch-release.key'), pubFile = path.join(dir, 'stackwatch-release.pub');

// Защита от случайной перезаписи: новый ключ = все хосты перестанут принимать обновления
if (existsSync(keyFile) || existsSync(pubFile)) {
  console.error(`Ключ уже есть в ${dir}. Новый не создаю: смена ключа ломает автообновление на всех хостах.`);
  process.exit(1);
}
if (existsSync(path.join(dir, '.git')) || existsSync(path.join(dir, 'agent.mjs'))) {
  console.error('Похоже на каталог репозитория. Закрытый ключ нельзя хранить в репозитории — укажите другой каталог.');
  process.exit(1);
}

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
// key id как в minisign: первые 8 байт SHA-256 от публичного ключа (так же считает lib/minisign.mjs)
const id = createHash('sha256').update(raw).digest().subarray(0, 8);
const line = Buffer.concat([Buffer.from('Ed'), id, raw]).toString('base64');

mkdirSync(dir, { recursive: true, mode: 0o700 });
writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
writeFileSync(pubFile, `untrusted comment: minisign public key ${Buffer.from(id).reverse().toString('hex').toUpperCase()}\n${line}\n`, { flag: 'wx' });

console.log(`Готово. Каталог: ${dir}

Публичный ключ (его можно показывать и прислать в чат):
${line}

Закрытый ключ: ${keyFile}
  1) его содержимое целиком -> GitHub, окружение "release", секрет RELEASE_SIGNING_KEY;
  2) сохраните копию в менеджере паролей;
  3) затем удалите файл с диска. Никому не отправляйте и не вставляйте в чаты.`);
