// A2S_INFO (Steam/Source Query) — проба игровых серверов: онлайн, карта, слоты.
// Протокол: https://developer.valvesoftware.com/wiki/Server_queries
//
// Безопасность: ответ сервера — недоверенный ввод. Принимаем один UDP-пакет до 1400 байт
// только с адреса цели, строки обрезаем и чистим от управляющих символов, split-пакеты отклоняем.
// Мы — клиент: отправляем 25–29 байт, усиления (amplification) с нашей стороны нет.
import dgram from 'node:dgram';
import net from 'node:net';
import dns from 'node:dns/promises';

const HEADER = Buffer.from([0xff, 0xff, 0xff, 0xff]);
const QUERY = Buffer.concat([HEADER, Buffer.from('TSource Engine Query\0', 'latin1')]);
// Управляющие и bidi-символы (U+202E и др.) вырезаем: имя сервера не должно «переворачивать» текст в панели и Telegram
const clean = (s, max = 128) => s.replace(/[\u0000-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max);

// Разбор ответа 0x49 (A2S_INFO). Бросает ошибку на любом несоответствии формату.
export function parseInfo(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 6 || buf.length > 1400) throw Error('Неверный размер ответа');
  if (buf.readInt32LE(0) !== -1) throw Error('Неподдерживаемый (split) ответ');
  if (buf[4] !== 0x49) throw Error('Неожиданный тип ответа');
  let o = 6; // 4 байта заголовка, тип, версия протокола
  const cstr = () => { const end = buf.indexOf(0, o); if (end < 0) throw Error('Обрезанная строка'); const v = clean(buf.toString('utf8', o, end)); o = end + 1; return v; };
  const name = cstr(), map = cstr(), folder = cstr(), game = cstr();
  if (o + 9 > buf.length) throw Error('Обрезанный ответ');
  o += 2; // Steam AppID
  const players = buf[o++], max_players = buf[o++], bots = buf[o++];
  const type = String.fromCharCode(buf[o++]), env = String.fromCharCode(buf[o++]);
  const password = buf[o++] === 1, vac = buf[o++] === 1;
  return { name, map, folder: clean(folder, 32), game: clean(game, 64), players, max_players, bots, password, vac,
    server_type: { d: 'dedicated', l: 'listen', p: 'proxy' }[type] ?? 'unknown', os: { l: 'linux', w: 'windows', m: 'mac', o: 'mac' }[env] ?? 'unknown' };
}

export async function queryInfo(host, port, timeoutMs = 3000) {
  const address = net.isIP(host) ? host : (await dns.lookup(host)).address;
  const socket = dgram.createSocket(net.isIPv6(address) ? 'udp6' : 'udp4');
  return new Promise((resolve, reject) => {
    let done = false, challenged = false;
    const finish = (err, value) => { if (done) return; done = true; clearTimeout(timer); socket.close(); err ? reject(err) : resolve(value); };
    const timer = setTimeout(() => finish(Error(`Нет ответа A2S за ${timeoutMs / 1000} с`)), timeoutMs);
    socket.on('error', e => finish(e));
    socket.on('message', (msg, rinfo) => {
      // Игнорируем пакеты не от цели (спуфинг из сети не должен влиять на результат)
      if (rinfo.address !== address || rinfo.port !== port) return;
      try {
        // S2C_CHALLENGE (0x41): повторяем запрос с 4 байтами челленджа (один раз)
        if (msg.length === 9 && msg.readInt32LE(0) === -1 && msg[4] === 0x41 && !challenged) {
          challenged = true;
          socket.send(Buffer.concat([QUERY, msg.subarray(5, 9)]), port, address);
          return;
        }
        finish(null, parseInfo(msg));
      } catch (e) { finish(e); }
    });
    socket.send(QUERY, port, address, e => e && finish(e));
  });
}

// A2S_PLAYER (0x55) с челленджем. Его отвечает игровой поток (A2S_INFO у части серверов отдаёт
// кэш/прокси), поэтому успешный ответ — признак, что сервер реально принимает игроков.
// Имена игроков не разбираем и не храним: берём только счётчик (приватность игроков).
export async function queryPlayers(host, port, timeoutMs = 3000) {
  const address = net.isIP(host) ? host : (await dns.lookup(host)).address;
  const socket = dgram.createSocket(net.isIPv6(address) ? 'udp6' : 'udp4');
  const request = challenge => Buffer.concat([HEADER, Buffer.from([0x55]), challenge]);
  return new Promise((resolve, reject) => {
    let done = false, challenged = false;
    const finish = (err, value) => { if (done) return; done = true; clearTimeout(timer); socket.close(); err ? reject(err) : resolve(value); };
    const timer = setTimeout(() => finish(Error(`Нет ответа A2S_PLAYER за ${timeoutMs / 1000} с`)), timeoutMs);
    socket.on('error', e => finish(e));
    socket.on('message', (msg, rinfo) => {
      if (rinfo.address !== address || rinfo.port !== port) return;
      if (msg.length > 1400 || msg.length < 5 || msg.readInt32LE(0) !== -1) return finish(Error('Неподдерживаемый ответ A2S_PLAYER'));
      if (msg[4] === 0x41 && msg.length === 9 && !challenged) { challenged = true; socket.send(request(msg.subarray(5, 9)), port, address); return; }
      if (msg[4] !== 0x44 || msg.length < 6) return finish(Error('Неожиданный ответ A2S_PLAYER'));
      finish(null, { players: msg[5] });
    });
    socket.send(request(Buffer.from([0xff, 0xff, 0xff, 0xff])), port, address, e => e && finish(e));
  });
}
