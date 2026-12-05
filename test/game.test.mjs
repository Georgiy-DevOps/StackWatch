import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { parseInfo, queryInfo } from '../lib/a2s.mjs';
import { probe, validateMonitor } from '../lib/probe.mjs';

// Ответ A2S_INFO в формате Source
function infoPacket({ name = 'EU-2 Arena', map = 'de_harbor', players = 38, max = 40 } = {}) {
  const str = s => Buffer.from(`${s}\0`, 'utf8');
  return Buffer.concat([Buffer.from([0xff, 0xff, 0xff, 0xff, 0x49, 17]), str(name), str(map), str('cstrike'), str('Counter-Strike'),
    Buffer.from([0x0a, 0x00, players, max, 2, 'd'.charCodeAt(0), 'l'.charCodeAt(0), 0, 1]), str('1.0.0')]);
}
// Фейковый игровой сервер: сначала требует challenge, как современные Source-серверы
async function fakeServer(t, reply = infoPacket()) {
  const server = dgram.createSocket('udp4');
  server.on('message', (msg, r) => {
    const tail = msg.subarray(msg.length - 4);
    if (msg.length === 25) server.send(Buffer.from([0xff, 0xff, 0xff, 0xff, 0x41, 1, 2, 3, 4]), r.port, r.address);
    else if (tail.equals(Buffer.from([1, 2, 3, 4]))) server.send(reply, r.port, r.address);
  });
  await new Promise(r => server.bind(0, '127.0.0.1', r));
  t.after(() => server.close());
  return server.address().port;
}

test('A2S parser: valid packet, control chars stripped, malformed and split packets rejected', () => {
  const info = parseInfo(infoPacket({ name: 'Evil\u0007<b>name</b>' }));
  assert.equal(info.name, 'Evil<b>name</b>'); // HTML не исполняется: UI выводит текстом, а здесь вырезаны управляющие символы
  assert.equal(info.players, 38); assert.equal(info.max_players, 40); assert.equal(info.server_type, 'dedicated'); assert.equal(info.os, 'linux'); assert.equal(info.vac, true);
  assert.throws(() => parseInfo(infoPacket().subarray(0, 12)));
  assert.throws(() => parseInfo(Buffer.concat([Buffer.from([0xfe, 0xff, 0xff, 0xff]), infoPacket().subarray(4)])), /split/);
  assert.throws(() => parseInfo(Buffer.alloc(2000, 0xff)));
  for (let i = 0; i < 200; i++) { // мини-фаззинг: случайный мусор не должен ронять процесс
    const junk = Buffer.from(Array.from({ length: Math.floor(Math.random() * 64) }, () => Math.floor(Math.random() * 256)));
    try { parseInfo(junk); } catch (e) { assert.ok(e instanceof Error); }
  }
});

test('A2S probe: challenge flow, full server is degraded, silent server is down, kind validation', async t => {
  const port = await fakeServer(t);
  const info = await queryInfo('127.0.0.1', port, 2000);
  assert.equal(info.map, 'de_harbor');
  const base = validateMonitor({ name: 'arena', kind: 'game', target: '127.0.0.1', port, timeout_ms: 2000 });
  assert.equal(base.port, port);
  const ok = await probe(base);
  assert.equal(ok.status, 'up'); assert.equal(ok.metrics.game.players, 38); assert.match(ok.detail, /38\/40 · de_harbor/);
  const fullPort = await fakeServer(t, infoPacket({ players: 40, max: 40 }));
  assert.equal((await probe({ ...base, port: fullPort })).status, 'degraded');
  const silent = dgram.createSocket('udp4'); await new Promise(r => silent.bind(0, '127.0.0.1', r)); t.after(() => silent.close());
  const down = await probe({ ...base, port: silent.address().port, timeout_ms: 600 });
  assert.equal(down.status, 'down');
  assert.equal(validateMonitor({ name: 'g', kind: 'game', target: 'eu1.example.net' }).port, 27015);
  assert.throws(() => validateMonitor({ name: 'g', kind: 'game', target: 'http://x' }), /игрового сервера/);
});
