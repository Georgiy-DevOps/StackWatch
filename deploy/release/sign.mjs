// Подпись релиза агента. Ключ подписи НЕ должен лежать на хабе и в репозитории.
//   node deploy/release/sign.mjs keygen <каталог-вне-репозитория>   # один раз
//   node deploy/release/sign.mjs sign <release.key>                 # ручная подпись (обычно это делает CI по тегу)
//   node deploy/release/sign.mjs verify                             # то же делает CI
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { generate, signFile, verifyFile, parseTrusted } from '../../lib/minisign.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const paths = { agent: path.join(root, 'agent.mjs'), sig: path.join(root, 'deploy/release/agent.mjs.minisig'), pub: path.join(root, 'deploy/release/stackwatch-release.pub') };
export const agentVersion = source => /const VERSION = '(\d+\.\d+\.\d+)'/.exec(source)?.[1] ?? (() => { throw Error('VERSION не найден в agent.mjs'); })();

export function verifyRelease(p = paths) {
  const agent = readFileSync(p.agent);
  const trusted = parseTrusted(verifyFile(readFileSync(p.pub, 'utf8'), agent, readFileSync(p.sig, 'utf8')));
  if (trusted.file !== 'agent.mjs' || trusted.version !== agentVersion(agent.toString())) throw Error('Подпись не для этой версии agent.mjs.');
  return trusted;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const [cmd, arg] = process.argv.slice(2);
  try {
    if (cmd === 'keygen') {
      if (!arg) throw Error('Укажите каталог для ключа (вне репозитория).');
      const dir = path.resolve(arg);
      if (dir.startsWith(root + path.sep)) throw Error('Ключ подписи нельзя хранить в репозитории.');
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const keyFile = path.join(dir, 'stackwatch-release.key');
      if (existsSync(keyFile)) throw Error('Ключ уже существует, не перезаписываю.');
      const k = generate();
      writeFileSync(keyFile, k.privatePem, { mode: 0o600, flag: 'wx' });
      writeFileSync(paths.pub, k.publicMinisign);
      console.log(`Закрытый ключ: ${keyFile} (сделайте офлайн-копию)\nПубличный: ${paths.pub} — закоммитьте его.`);
    } else if (cmd === 'sign') {
      if (!arg) throw Error('Укажите файл закрытого ключа.');
      const agent = readFileSync(paths.agent);
      const trusted = `file=agent.mjs version=${agentVersion(agent.toString())} timestamp=${Math.floor(Date.now() / 1000)}`;
      writeFileSync(paths.sig, signFile(readFileSync(arg, 'utf8'), agent, trusted));
      console.log(`Подписано: ${trusted}`); verifyRelease();
    } else if (cmd === 'verify') {
      if (!existsSync(paths.pub)) { console.log('Публичного ключа нет — подпись ещё не настроена, пропускаю.'); process.exit(0); }
      // Подпись делает CI при выпуске тега (release.yml), в репозитории её может не быть
      if (!existsSync(paths.sig)) { console.log('agent.mjs.minisig нет в репозитории — агент подписывает CI при релизе (docs/releases.md).'); process.exit(0); }
      console.log('Подпись верна:', verifyRelease());
    } else throw Error('Команды: keygen <каталог> | sign <ключ> | verify');
  } catch (e) { console.error(e.message); process.exit(1); }
}
