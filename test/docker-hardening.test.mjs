// Регрессия закалки контейнеров: проверяем файлы compose/Dockerfile текстом, без Docker.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
// Блоки сервисов: «  имя:» на втором уровне под services:
function services(yaml) {
  const body = yaml.split(/^services:\s*$/m)[1].split(/^\S/m)[0];
  return [...body.matchAll(/^ {2}([\w-]+):\n((?: {4}.*\n|\s*\n)*)/gm)].map(m => ({ name: m[1], text: m[2] }));
}

test('Dockerfile: базовый образ закреплён по digest, процесс не root', () => {
  const df = read('Dockerfile');
  for (const from of df.match(/^FROM .+$/gm)) assert.match(from, /@sha256:[a-f\d]{64}/, from);
  assert.match(df, /^USER node$/m);
});

test('compose: каждый сервис read_only, cap_drop ALL, no-new-privileges, pids_limit, лимит логов, образ по digest', () => {
  for (const file of ['compose.yaml', 'compose.production.yaml', 'compose.watchdog.yaml']) {
    const list = services(read(file));
    assert.ok(list.length > 0, `${file}: не найдено сервисов`);
    for (const s of list) {
      const where = `${file}: ${s.name}`;
      assert.match(s.text, /read_only: true/, where);
      assert.match(s.text, /cap_drop:\n\s+- ALL/, where);
      assert.match(s.text, /no-new-privileges:true/, where);
      assert.match(s.text, /pids_limit: \d+/, where);
      assert.match(s.text, /max-size:/, where);
      assert.match(s.text, /\/tmp:rw,noexec,nosuid/, where);
      // cap_add — только NET_BIND_SERVICE (Caddy на 80/443)
      for (const cap of s.text.match(/cap_add:\n((?:\s+- .+\n)+)/)?.[1].match(/- (\S+)/g) ?? []) assert.equal(cap, '- NET_BIND_SERVICE', where);
      const image = /^ {4}image: (.+)$/m.exec(s.text)?.[1];
      if (image) assert.match(image, /@sha256:[a-f\d]{64}$/, where);
      assert.doesNotMatch(s.text, /privileged: true|network_mode: host|pid: host|docker\.sock/, where);
    }
  }
});

test('.dockerignore: ключи и данные не попадают в образ (Dockerfile копирует deploy/ целиком)', () => {
  const ignore = read('.dockerignore').split('\n').map(l => l.trim());
  for (const p of ['**/*.key', '**/*.pem', '**/*.sqlite', '**/*.tar.age', 'data', 'backups', '.env']) assert.ok(ignore.includes(p), p);
});

test('в репозитории нет посторонних бинарных пакетов', () => {
  assert.equal(existsSync(new URL('../minisign-0.1.0-py3-none-any.whl', import.meta.url)), false);
});
