import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import http from 'node:http';
import { validateMonitor, probe } from '../lib/probe.mjs';
import { parsePrometheus, parseTick, rconCommand, rconPacket, validateGame, tickrate } from '../lib/gametelemetry.mjs';

function infoPacket({ players = 10, max = 40, password = 0 } = {}) {
  const str = s => Buffer.from(`${s}\0`, 'utf8');
  return Buffer.concat([Buffer.from([0xff, 0xff, 0xff, 0xff, 0x49, 17]), str('Arena'), str('de_harbor'), str('cstrike'), str('CS'),
    Buffer.from([0x0a, 0x00, players, max, 0, 'd'.charCodeAt(0), 'l'.charCodeAt(0), password, 1]), str('1.0.0')]);
}
// Фейковый Source-сервер: A2S_INFO и A2S_PLAYER, оба с челленджем
async function fakeGame(t, { players = 10, max = 40, password = 0, answerPlayers = true } = {}) {
  const s = dgram.createSocket('udp4');
  const ch = Buffer.from([9, 8, 7, 6]);
  s.on('message', (msg, r) => {
    const type = msg[4], tail = msg.subarray(msg.length - 4);
    if (!tail.equals(ch)) return s.send(Buffer.concat([Buffer.from([0xff, 0xff, 0xff, 0xff, 0x41]), ch]), r.port, r.address);
    if (type === 0x54) s.send(infoPacket({ players, max, password }), r.port, r.address);
    if (type === 0x55 && answerPlayers) s.send(Buffer.concat([Buffer.from([0xff, 0xff, 0xff, 0xff, 0x44, players]), Buffer.from('\0Secret Player\0', 'utf8')]), r.port, r.address);
  });
  await new Promise(r => s.bind(0, '127.0.0.1', r));
  t.after(() => s.close());
  return s.address().port;
}
// Фейковый Source RCON
async function fakeRcon(t, { password = 'pw', reply = 'CPU   NetIn   NetOut    Uptime  Maps   FPS   Players  Svms    +-ms   ~tick\n 10.0      0.0      0.0       5     0  63.50       0    0.00    0.00    0.00\n' } = {}) {
  const seen = [];
  const srv = net.createServer(sock => {
    let buf = Buffer.alloc(0);
    sock.on('data', d => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4 && buf.length >= buf.readInt32LE(0) + 4) {
        const size = buf.readInt32LE(0), id = buf.readInt32LE(4), type = buf.readInt32LE(8), body = buf.toString('utf8', 12, 4 + size - 2);
        buf = buf.subarray(size + 4); seen.push({ type, body });
        if (type === 3) { sock.write(rconPacket(id, 0, '')); sock.write(rconPacket(body === password ? id : -1, 2, '')); }
        if (type === 2) sock.write(rconPacket(id, 0, reply));
      }
    });
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  return { port: srv.address().port, seen };
}

test('game: валидация — пароль RCON не хранится, env только RCON_*, команды из allowlist', () => {
  assert.deepEqual(validateGame(undefined), { tick_source: 'off', tick_warn: 0, join_check: false, expect_password: false });
  const g = validateGame({ tick_source: 'rcon', rcon_password_env: 'RCON_EU1', rcon_password: 'leak', rcon_port: 27015 });
  assert.equal(g.rcon_password, undefined); assert.equal(g.rcon_command, 'stats');
  for (const env of ['ACCESS_KEY', 'HEALTH_TOKEN', 'rcon_eu', 'RCON_']) assert.throws(() => validateGame({ tick_source: 'rcon', rcon_password_env: env }), /RCON_/);
  assert.throws(() => validateGame({ tick_source: 'rcon', rcon_password_env: 'RCON_A', rcon_command: 'quit' }), /stats/);
  assert.throws(() => validateGame({ tick_source: 'exporter', exporter_url: 'file:///etc/passwd', exporter_metric: 'x' }));
  assert.throws(() => validateGame({ tick_source: 'exporter', exporter_url: 'http://u:p@h/metrics', exporter_metric: 'x' }));
  assert.throws(() => validateGame({ tick_source: 'exporter', exporter_url: 'http://h/metrics', exporter_metric: 'x{evil}' }));
  // В validateMonitor игровые настройки сохраняются при правке без поля game
  const m = validateMonitor({ name: 'a', kind: 'game', target: '127.0.0.1', game: { tick_source: 'off', join_check: true } });
  assert.equal(validateMonitor({ name: 'b' }, m).game.join_check, true);
  assert.equal(validateMonitor({ name: 'web', kind: 'http', target: 'https://example.com/' }).game, null);
});

test('game: разбор Prometheus и ответов stats/tps', () => {
  const text = '# HELP srcds_tickrate tick\nsrcds_tickrate{server="a"} 64\nsrcds_tickrate{server="b"} 31.5\nsrcds_tickrate_total 9\nother 1\n';
  assert.equal(parsePrometheus(text, 'srcds_tickrate'), 31.5, 'худший инстанс');
  assert.equal(parsePrometheus('x 1', 'srcds_tickrate'), null);
  assert.equal(parseTick('stats', 'CPU   NetIn   NetOut    Uptime  Maps   FPS   Players\n 10.0 0.0 0.0 5 0 128.00 3\n'), 128);
  assert.equal(parseTick('tps', '§6TPS from last 1m, 5m, 15m: §a19.5, §a20.0, §a20.0'), 19.5);
  assert.equal(parseTick('stats', 'Unknown command'), null);
});

test('game: RCON — авторизация, фиксированная команда, неверный пароль', async t => {
  const { port, seen } = await fakeRcon(t);
  const out = await rconCommand({ host: '127.0.0.1', port, password: 'pw', command: 'stats', timeoutMs: 2000 });
  assert.equal(parseTick('stats', out), 63.5);
  assert.deepEqual(seen.map(s => s.type), [3, 2]); assert.equal(seen[1].body, 'stats');
  await assert.rejects(rconCommand({ host: '127.0.0.1', port, password: 'bad', command: 'stats', timeoutMs: 2000 }), /неверный пароль/);
  await assert.rejects(rconCommand({ host: '127.0.0.1', port, password: 'pw', command: 'changelevel x', timeoutMs: 2000 }), /allowlist/);
  // Пароль берётся из env по имени; без переменной — понятная ошибка, без падения
  const m = { target: '127.0.0.1', game: { tick_source: 'rcon', rcon_port: port, rcon_password_env: 'RCON_T', rcon_command: 'stats' } };
  assert.deepEqual(await tickrate(m, 2000, { env: { RCON_T: 'pw' } }), { tickrate: 63.5 });
  assert.match((await tickrate(m, 2000, { env: {} })).error, /RCON_T/);
});

test('game: probe — тикрейт ниже порога, проверка входа, пароль и молчащий A2S_PLAYER', async t => {
  const exporter = http.createServer((req, res) => res.end('srcds_tickrate 40\n'));
  await new Promise(r => exporter.listen(0, '127.0.0.1', r)); t.after(() => exporter.close());
  const port = await fakeGame(t);
  const m = validateMonitor({ name: 'arena', kind: 'game', target: '127.0.0.1', port, timeout_ms: 2000, game: { tick_source: 'exporter', exporter_url: `http://127.0.0.1:${exporter.address().port}/metrics`, exporter_metric: 'srcds_tickrate', tick_warn: 60, join_check: true } });
  const r = await probe(m);
  assert.equal(r.status, 'degraded');
  assert.equal(r.metrics.game.tickrate, 40, r.detail);
  assert.equal(r.metrics.game.join.ok, true);
  assert.match(r.detail, /Тикрейт 40 < 60/);
  assert.ok(!JSON.stringify(r).includes('Secret Player'), 'имена игроков не сохраняются');

  const ok = await probe({ ...m, game: { ...m.game, tick_warn: 30 } });
  assert.equal(ok.status, 'up'); assert.match(ok.detail, /40 tick/);

  const locked = await fakeGame(t, { password: 1 });
  const lr = await probe({ ...m, port: locked, game: { tick_source: 'off', join_check: true } });
  assert.equal(lr.metrics.game.join.ok, false); assert.match(lr.detail, /паролем/);
  assert.equal((await probe({ ...m, port: locked, game: { tick_source: 'off', join_check: true, expect_password: true } })).status, 'up');

  const frozen = await fakeGame(t, { answerPlayers: false });
  const fr = await probe({ ...m, port: frozen, timeout_ms: 1500, game: { tick_source: 'off', join_check: true } });
  assert.equal(fr.status, 'degraded'); assert.match(fr.detail, /вход, вероятно, невозможен/);
});
