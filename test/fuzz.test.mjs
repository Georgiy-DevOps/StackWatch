// Фаззинг сетевых входов: ингест push-агентов, A2S, игровой SDK, экспортер/RCON, журнал, tar.
// Инвариант для всех парсеров: на любом мусоре — только ожидаемая ошибка (InputError / Error с
// понятным текстом), никаких TypeError/RangeError, зависаний и «грязных» строк на выходе.
// Воспроизвести падение: FUZZ_SEED=<seed из сообщения> node --test test/fuzz.test.mjs
// Дольше погонять локально: FUZZ_ITERATIONS=200000 node --test test/fuzz.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { rng, value, header, mutate, mutateBytes, ITERATIONS, SEED, LONG_RUN, walkStrings } from './fuzz/gen.mjs';
import { InputError } from '../lib/probe.mjs';
import { sanitizeMetrics, resultFromMetrics, verify, sign } from '../lib/ingest.mjs';
import { parseInfo } from '../lib/a2s.mjs';
import { sanitizeCrash, sanitizeServerStats, fingerprint } from '../lib/gamesdk.mjs';
import { parsePrometheus, parseTick } from '../lib/gametelemetry.mjs';
import { sanitizeLogs, ftsQuery, HostLogs } from '../lib/logs.mjs';
import { untar } from '../lib/tar.mjs';
import { Store } from '../lib/store.mjs';
import { createApp } from '../server.mjs';

// Управляющие символы и bidi/невидимые символы (подмена текста в панели и Telegram)
const DIRTY = /[\u0000-\u0008\u000b-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
const clean = (out, ctx) => walkStrings(out, (s, at) => assert.ok(!DIRTY.test(s), `${ctx}: грязная строка в ${at}: ${JSON.stringify(s.slice(0, 80))}`));

// Запуск цели: допустима только ожидаемая ошибка; всё остальное — находка фаззера
function expectOnly(fn, allowed, ctx) {
  try { return { ok: true, value: fn() }; } catch (e) {
    if (!allowed(e)) { e.message = `${ctx}: ${e.constructor.name}: ${e.message}`; throw e; }
    return { ok: false, error: e };
  }
}
const isInput = e => e instanceof InputError && e.status >= 400 && e.status < 500;

const METRICS = {
  cpu: 12.5, ram: 40, disk: 70, hostname: 'srv-1', platform: 'linux', os: 'Debian 13', agent_version: '2.2.0', uptime_seconds: 3600,
  load: [0.5, 0.4, 0.3], disks: [{ mount: '/', used: 70, total_gb: 50 }], services: [{ name: 'nginx', status: 'active' }],
  logs: [{ ts: 1765000000000, priority: 3, unit: 'sshd.service', message: 'Failed password for root token=abc' }],
  failed_units: ['x.service'], runbooks: ['restart-web'], runbook_results: [{ id: '00000000-0000-4000-8000-000000000000', ok: true, code: 0, detail: 'ok' }],
  pending_reboot: false, event_errors: 1, gate: { ssh_fingerprint: 'SHA256:' + 'A'.repeat(43), rdp: 'loopback' },
  top: [{ pid: 1, name: 'srcds_linux', cpu: 99, rss_mb: 100, threads: 4, top_threads: [{ name: 'main', cpu: 90 }] }],
  security: { auth_failed: 1, rdp_failed: 0, failed_ips: ['203.0.113.7'], listen_ports: [22, 443], admins: ['root'], firewall: 'active', defender: 'unknown', logins: [{ method: 'publickey', user: 'root', ip: '203.0.113.7' }], sudo: [{ user: 'deploy', as: 'root' }] },
  fim: { entries: [['/etc/passwd', 'a'.repeat(64)]], gaps: [], source: 'agent' }, security_updates: 2,
  packages: { ecosystem: 'Debian:13', list: [['openssl', '3.0.0']] }
};
const MONITOR = { id: 'm', cpu_warn: 90, ram_warn: 90, disk_warn: 90, security_baseline: { ports: [22], admins: ['root'], files: { '/etc/passwd': 'b'.repeat(64) } } };

test('fuzz: sanitizeMetrics + resultFromMetrics — только InputError, чистые и ограниченные данные', () => {
  const r = rng(SEED);
  let accepted = 0;
  for (let i = 0; i < ITERATIONS; i++) {
    const input = r.next() < 0.85 ? mutate(r, METRICS, r.int(1, 6)) : value(r);
    const ctx = `seed=${SEED} iter=${i}`;
    const res = expectOnly(() => sanitizeMetrics(input), isInput, ctx);
    if (!res.ok) continue;
    accepted++;
    const out = res.value;
    clean(out, ctx);
    // Результат детерминированно сериализуем и ограничен по размеру (защита БД от раздувания)
    assert.ok(JSON.stringify(out).length < 512 * 1024, `${ctx}: слишком большой результат`);
    for (const k of ['cpu', 'ram', 'disk']) assert.ok(out[k] >= 0 && out[k] <= 100, ctx);
    const result = resultFromMetrics(structuredClone(MONITOR), structuredClone(out));
    assert.ok(['up', 'degraded'].includes(result.status), ctx);
    clean(result.detail, ctx);
  }
  // Фаззер должен реально проходить парсер, а не отваливаться на первой проверке
  assert.ok(accepted > ITERATIONS * 0.2, `принято слишком мало входов: ${accepted}`);
});

test('fuzz: verify (подпись/время ингеста) — только InputError 401/409/429 на мусорных заголовках', () => {
  const r = rng(SEED + 1), key = 'k'.repeat(64), now = 1765000000000, raw = Buffer.from('{}');
  for (let i = 0; i < ITERATIONS; i++) {
    const ts = r.pick([String(now), String(now - 61000), String(now + r.int(-70000, 70000)), header(r), undefined, '1e12', ' 1765000000000', '01765000000000']);
    const good = typeof ts === 'string' && /^\d{13}$/.test(ts) ? sign(key, 'm', ts, raw) : 'x';
    const sig = r.pick([good, good.toUpperCase(), good.slice(0, 63), header(r), undefined, 'a'.repeat(64)]);
    const res = expectOnly(() => verify({ key, monitorId: 'm', timestamp: ts, signature: sig, rawBody: raw, lastPushTs: r.pick([0, now - 1000, now]), now }), e => isInput(e) && [401, 409, 429].includes(e.status), `seed=${SEED + 1} iter=${i}`);
    // Принять можно только корректно подписанный пакет в окне времени
    if (res.ok) { assert.equal(sig, good); assert.ok(Math.abs(Number(ts) - now) <= 60000); }
  }
});

// Валидный ответ A2S_INFO
function a2sPacket({ name = 'My Server', map = 'de_dust2', folder = 'csgo', game = 'Counter-Strike' } = {}) {
  const s = v => Buffer.concat([Buffer.from(v, 'utf8'), Buffer.from([0])]);
  return Buffer.concat([Buffer.from([0xff, 0xff, 0xff, 0xff, 0x49, 0x11]), s(name), s(map), s(folder), s(game), Buffer.from([0xda, 0x02, 10, 32, 0, 0x64, 0x6c, 0, 1])]);
}

test('fuzz: A2S parseInfo — на любом пакете Error, а не исключение движка; строки чистые и короткие', () => {
  const r = rng(SEED + 2), base = a2sPacket();
  let accepted = 0;
  for (let i = 0; i < ITERATIONS; i++) {
    const pkt = r.next() < 0.8 ? mutateBytes(r, base) : r.next() < 0.5 ? a2sPacket({ name: header(r), map: '\u202emap', game: 'x'.repeat(r.int(0, 2000)) }) : Buffer.from(Array.from({ length: r.int(0, 1500) }, () => r.int(0, 255)));
    const ctx = `seed=${SEED + 2} iter=${i}`;
    const res = expectOnly(() => parseInfo(pkt), e => e.constructor === Error, ctx);
    if (!res.ok) continue;
    accepted++;
    const out = res.value;
    clean(out, ctx);
    assert.ok(out.name.length <= 128 && out.map.length <= 128 && out.folder.length <= 32 && out.game.length <= 64, ctx);
    for (const k of ['players', 'max_players', 'bots']) assert.ok(Number.isInteger(out[k]) && out[k] >= 0 && out[k] <= 255, ctx);
  }
  assert.ok(accepted > 0);
});

test('fuzz: игровой SDK — sanitizeServerStats/sanitizeCrash/fingerprint', () => {
  const r = rng(SEED + 3);
  const stats = { ccu: 120, matchmaking: { queue: 3, wait_ms_p50: 1000, wait_ms_p95: 5000, matches_started: 2 }, regions: [{ region: 'eu-west', players: 80, ping_ms_p50: 40 }], build: '1.0.3' };
  const crash = { type: 'NullReferenceException', message: 'at C:\\Users\\bob\\game mail bob@example.com', stack: 'at Foo.Bar() 0x1234\nat Main:42', platform: 'windows', version: '1.0.3', engine: 'unity' };
  for (let i = 0; i < ITERATIONS; i++) {
    const ctx = `seed=${SEED + 3} iter=${i}`;
    const s = expectOnly(() => sanitizeServerStats(r.next() < 0.85 ? mutate(r, stats, r.int(1, 4)) : value(r)), isInput, ctx);
    if (s.ok) { clean(s.value, ctx); assert.ok(s.value.regions.length <= 64, ctx); }
    const c = expectOnly(() => sanitizeCrash(r.next() < 0.85 ? mutate(r, crash, r.int(1, 4)) : value(r)), isInput, ctx);
    if (c.ok) {
      clean({ ...c.value, stack: c.value.stack.replace(/\n/g, ' ') }, ctx);
      assert.ok(c.value.stack.split('\n').length <= 40 && JSON.stringify(c.value).length < 32768, ctx);
      assert.match(fingerprint(c.value), /^[a-f\d]{16}$/);
      // Личные данные не переживают чистку
      assert.ok(!/bob@example\.com|Users\\bob/.test(JSON.stringify(c.value)), ctx);
    }
  }
});

test('fuzz: ответы экспортера и RCON — parsePrometheus/parseTick только число в диапазоне или null', () => {
  const r = rng(SEED + 4);
  const prom = Buffer.from('# HELP tick\nserver_tps{instance="a"} 19.98\nserver_tps 20\n');
  for (let i = 0; i < ITERATIONS; i++) {
    const text = r.next() < 0.7 ? mutateBytes(r, prom).toString('utf8') : header(r);
    const v = parsePrometheus(text, 'server_tps');
    assert.ok(v === null || (Number.isFinite(v) && v >= 0 && v < 100000), `seed=${SEED + 4} iter=${i}`);
    for (const cmd of ['tps', 'stats']) {
      const t = parseTick(cmd, r.next() < 0.5 ? mutateBytes(r, Buffer.from('CPU In Out Uptime Users FPS\n10.0 0 0 1 0 64.0\n§aTPS from last 1m: 20.0')).toString('utf8') : text);
      assert.ok(t === null || (Number.isFinite(t) && t >= 0), `seed=${SEED + 4} iter=${i} ${cmd}`);
    }
  }
});

test('fuzz: журнал хоста — sanitizeLogs и FTS-поиск не ломают SQLite и не пропускают синтаксис FTS', t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-fuzz-'));
  const store = new Store(path.join(dir, 'pulsewatch.sqlite'));
  t.after(() => { store.close(); rmSync(dir, { recursive: true, force: true }); });
  const logs = new HostLogs(store), r = rng(SEED + 5), id = '00000000-0000-4000-8000-000000000001';
  // Каждая итерация пишет в SQLite и FTS: в обычном CI держим её короткой, чтобы не отнимать CPU
  // у параллельных тестов с таймаутами (реальный агент в push-agent.test.mjs)
  for (let i = 0; i < (LONG_RUN ? ITERATIONS : 300); i++) {
    const ctx = `seed=${SEED + 5} iter=${i}`;
    const list = sanitizeLogs(r.next() < 0.8 ? mutate(r, METRICS.logs, r.int(1, 4)) : value(r));
    if (list) {
      for (const l of list) { assert.ok(l.message.length <= 300 && !/[\u0000-\u0008\u000b-\u001f\u007f]/.test(l.message), ctx); assert.match(l.unit, /^[\w@.:-]*$/); }
      logs.add(id, list);
    }
    const q = r.pick([header(r), 'NEAR(a b)', 'a OR b', '"unterminated', 'col:val', 'a*', '-a', '^a', '((((', 'AND', String.fromCharCode(...Array.from({ length: r.int(0, 30) }, () => r.int(0, 0x2fff)))]);
    const fts = ftsQuery(q);
    // Каждое слово — отдельная фраза в кавычках: операторы FTS не интерпретируются
    assert.match(fts, /^(?:"[^"]+"(?: "[^"]+")*)?$/, ctx);
    expectOnly(() => logs.search(id, { q, priority: r.int(-2, 9), limit: r.pick([0, -1, 1e9, 'x', 10]), before: r.pick([null, 0, -1, 2 ** 60, 'x']) }), isInput, ctx);
  }
});

test('fuzz: untar (восстановление копии) — только Error, без выхода за allowlist и зависаний', () => {
  const r = rng(SEED + 6);
  // Мини-архив из одного файла manifest.json
  const h = Buffer.alloc(512), data = Buffer.from('{"version":2}');
  h.write('manifest.json', 0, 'ascii'); h.write('0000600\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148); h.write('0', 156); h.write('ustar\u000000', 257);
  let sum = 0; for (const b of h) sum += b; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  const archive = Buffer.concat([h, data, Buffer.alloc(512 - data.length), Buffer.alloc(1024)]);
  assert.equal(untar(archive, ['manifest.json']).get('manifest.json').toString(), '{"version":2}');
  for (let i = 0; i < ITERATIONS; i++) {
    const res = expectOnly(() => untar(mutateBytes(r, archive), ['manifest.json']), e => e.constructor === Error, `seed=${SEED + 6} iter=${i}`);
    if (res.ok) for (const [name, buf] of res.value) { assert.equal(name, 'manifest.json'); assert.ok(buf.length <= archive.length); }
  }
});

test('fuzz: HTTP /api/ingest — подписанный мусор никогда не даёт 500 и не роняет хаб', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stackwatch-fuzz-http-'));
  const accessKey = 'fuzz-access-key-very-long';
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, accessKey, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const call = (route, options = {}) => fetch(`${app.origin}${route}`, options);
  const login = await call('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ key: accessKey }) });
  const headers = { Cookie: login.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', Origin: app.origin };
  // Подпись требует шаг ≥5 с и окно ±60 с: на одну проверку — до ~22 принятых пакетов, поэтому хостов несколько
  const hosts = [];
  for (let i = 0; i < 8; i++) {
    const res = await call('/api/monitors', { method: 'POST', headers, body: JSON.stringify({ name: `fuzz-${i}`, kind: 'push', target: 'fuzz', interval_seconds: 30 }) });
    const { id, push_key } = await res.json();
    hosts.push({ id, key: push_key, ts: Date.now() - 55000 });
  }
  const r = rng(SEED + 7), base = Buffer.from(JSON.stringify(METRICS));
  const n = Math.min(160, ITERATIONS), statuses = new Map();
  for (let i = 0; i < n; i++) {
    const h = hosts[i % hosts.length]; h.ts += 5001;
    const body = r.next() < 0.5 ? Buffer.from(JSON.stringify(mutate(r, METRICS, r.int(1, 6)))) : mutateBytes(r, base);
    const ts = String(h.ts);
    const res = await call(`/api/ingest/${h.id}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(h.key, h.id, ts, body) } });
    statuses.set(res.status, (statuses.get(res.status) ?? 0) + 1);
    assert.ok(res.status < 500, `seed=${SEED + 7} iter=${i}: HTTP ${res.status} ${await res.text()}`);
  }
  // После обстрела хаб жив и отдаёт снимок
  const snap = await call('/api/snapshot', { headers });
  assert.equal(snap.status, 200);
  clean((await snap.json()).monitors.map(m => m.result?.detail ?? ''), 'snapshot');
  assert.ok(statuses.get(202) > 0, `ни один пакет не принят: ${JSON.stringify([...statuses])}`);
});

test('ReDoS: худшие входы для регэкспов чистки укладываются в линейное время', () => {
  // Находка фаззинга: «a.a.a.…» в крэш-репорте (публичный ключ клиента) давал квадратичный перебор
  const worst = ['a.', '1.', 'a-', 'a@', '/home/', 'C:\\Users\\', 'password ', 'authorization: bearer ', '1234567:'];
  for (const unit of worst) {
    const big = unit.repeat(Math.ceil(16384 / unit.length));
    const t0 = performance.now();
    sanitizeCrash({ type: big.slice(0, 128), message: big.slice(0, 512), stack: big });
    sanitizeLogs([{ ts: 1, message: unit.repeat(Math.ceil(262144 / unit.length)) }]);
    const ms = performance.now() - t0;
    assert.ok(ms < 250, `${JSON.stringify(unit)}: ${ms.toFixed(0)} мс`);
  }
});
