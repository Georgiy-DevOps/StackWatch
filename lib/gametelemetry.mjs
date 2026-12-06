// Игровая телеметрия глубже A2S_INFO: тикрейт сервера и проверка «можно ли зайти».
//
// Тикрейт — главный показатель здоровья игрового сервера: онлайн 64/64 при тикрейте 20 вместо 64
// означает, что матч «плывёт», хотя A2S бодро отвечает. Источники:
//  - exporter: Prometheus-метрика с HTTP(S)-эндпоинта (рекомендуется: только чтение);
//  - rcon: Source RCON по TCP, одна фиксированная команда из allowlist (stats или tps).
//    Пароль RCON в базе НЕ хранится: в конфиге только имя переменной окружения RCON_*, сам пароль —
//    в .env хаба. Так он не попадает ни в snapshot, ни в бэкапы, ни в ответы API.
//    RCON идёт открытым текстом: используйте только в приватной сети, VPN или через loopback.
// Проверка входа: A2S_PLAYER с челленджем (его отвечает игровой поток, а не кэш A2S_INFO),
// свободные слоты и отсутствие неожиданного пароля.
import net from 'node:net';
import { InputError } from './probe.mjs';

const METRIC_RE = /^[a-zA-Z_:][a-zA-Z\d_:]{0,127}$/;
const ENV_RE = /^RCON_[A-Z\d_]{1,40}$/;
export const RCON_COMMANDS = ['stats', 'tps'];

function int(v, fallback, min, max, label) {
  const n = v === undefined || v === null || v === '' ? fallback : Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new InputError(`${label}: целое число от ${min} до ${max}.`);
  return n;
}

export function validateGame(input) {
  const g = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const tick_source = g.tick_source ?? 'off';
  if (!['off', 'exporter', 'rcon'].includes(tick_source)) throw new InputError('Источник тикрейта: off, exporter или rcon.');
  const out = { tick_source, tick_warn: int(g.tick_warn, 0, 0, 1000, 'Минимальный тикрейт'), join_check: g.join_check === true, expect_password: g.expect_password === true };
  if (tick_source === 'exporter') {
    let u; try { u = new URL(String(g.exporter_url ?? '')); } catch { throw new InputError('Адрес экспортера: полный URL, например http://10.0.0.5:9137/metrics.'); }
    if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.hash) throw new InputError('Экспортер: HTTP(S) без логина, пароля и #.');
    const metric = String(g.exporter_metric ?? '').trim();
    if (!METRIC_RE.test(metric)) throw new InputError('Имя метрики: латиница, цифры, _ и : (как в Prometheus).');
    Object.assign(out, { exporter_url: u.href, exporter_metric: metric });
  }
  if (tick_source === 'rcon') {
    const env = String(g.rcon_password_env ?? '').trim();
    if (!ENV_RE.test(env)) throw new InputError('Пароль RCON: имя переменной окружения вида RCON_EU1 (сам пароль — в .env хаба).');
    if (!RCON_COMMANDS.includes(g.rcon_command ?? 'stats')) throw new InputError('Команда RCON: stats (Source) или tps (Minecraft Paper/Spigot).');
    Object.assign(out, { rcon_port: int(g.rcon_port, 27015, 1, 65535, 'Порт RCON'), rcon_password_env: env, rcon_command: g.rcon_command ?? 'stats' });
  }
  // Хост, на котором крутится сервер игры (push-агент): с него берётся снимок процессов при просадке
  if (g.host_monitor_id) { if (!/^[a-f\d-]{36}$/.test(String(g.host_monitor_id))) throw new InputError('Хост сервера: id push-агента.'); out.host_monitor_id = String(g.host_monitor_id); }
  return out;
}

// ---------- Prometheus exporter ----------
// Берём минимум по всем сериям метрики: при нескольких инстансах важен худший.
export function parsePrometheus(text, metric) {
  let worst = null;
  for (const line of String(text).split('\n')) {
    if (!line.startsWith(metric)) continue;
    const rest = line.slice(metric.length);
    const m = /^(\{[^}]{0,1024}\})?\s+([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)(\s|$)/.exec(rest);
    if (!m) continue;
    const v = Number(m[2]);
    if (Number.isFinite(v) && v >= 0 && v < 100000 && (worst === null || v < worst)) worst = v;
  }
  return worst;
}
export async function scrapeExporter(url, metric, timeoutMs, fetchImpl = fetch) {
  const res = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs), headers: { Accept: 'text/plain', 'User-Agent': 'StackWatch/2.0' } });
  if (!res.ok) throw Error(`экспортер ответил ${res.status}`);
  // Читаем не больше 1 МБ: экспортер — недоверенный источник
  const reader = res.body.getReader(), chunks = []; let size = 0;
  for (;;) { const { done, value } = await reader.read(); if (done) break; size += value.length; if (size > 1 << 20) { reader.cancel(); throw Error('ответ экспортера больше 1 МБ'); } chunks.push(value); }
  const v = parsePrometheus(Buffer.concat(chunks).toString('utf8'), metric);
  if (v === null) throw Error(`метрика ${metric} не найдена`);
  return Math.round(v * 100) / 100;
}

// ---------- Source RCON ----------
// https://developer.valvesoftware.com/wiki/Source_RCON_Protocol
const AUTH = 3, EXEC = 2, AUTH_RESPONSE = 2;
export function rconPacket(id, type, body) {
  const b = Buffer.from(body, 'utf8');
  const p = Buffer.alloc(14 + b.length);
  p.writeInt32LE(10 + b.length, 0); p.writeInt32LE(id, 4); p.writeInt32LE(type, 8); b.copy(p, 12);
  return p;
}
export function rconCommand({ host, port, password, command, timeoutMs = 3000 }) {
  if (!RCON_COMMANDS.includes(command)) return Promise.reject(Error('команда вне allowlist'));
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    let buf = Buffer.alloc(0), authed = false, output = '', total = 0, quiet = null, done = false;
    const finish = (err, value) => { if (done) return; done = true; clearTimeout(timer); clearTimeout(quiet); socket.destroy(); err ? reject(err) : resolve(value); };
    const timer = setTimeout(() => finish(Error(`RCON не ответил за ${timeoutMs / 1000} с`)), timeoutMs);
    socket.once('connect', () => socket.write(rconPacket(1, AUTH, password)));
    socket.on('error', e => finish(Error(`RCON: ${e.code ?? e.message}`)));
    socket.on('close', () => finish(output ? null : Error('RCON закрыл соединение'), output));
    socket.on('data', chunk => {
      total += chunk.length;
      if (total > 65536) return finish(Error('слишком большой ответ RCON'));
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 4) {
        const size = buf.readInt32LE(0);
        if (size < 10 || size > 8192) return finish(Error('некорректный пакет RCON'));
        if (buf.length < size + 4) break;
        const id = buf.readInt32LE(4), type = buf.readInt32LE(8);
        const body = buf.toString('utf8', 12, 4 + size - 2);
        buf = buf.subarray(size + 4);
        if (!authed) {
          if (type !== AUTH_RESPONSE) continue; // пустой RESPONSE_VALUE перед AUTH_RESPONSE — норма для Source
          if (id === -1) return finish(Error('RCON: неверный пароль'));
          authed = true;
          socket.write(rconPacket(2, EXEC, command));
        } else if (id === 2) {
          output += body;
          // Ответ может прийти несколькими пакетами: ждём 150 мс тишины
          clearTimeout(quiet); quiet = setTimeout(() => finish(null, output), 150);
        }
      }
    });
  });
}
// stats (Source): строка заголовка с колонкой FPS, под ней значения
// tps (Paper/Spigot): «TPS from last 1m, 5m, 15m: 20.0, 19.98, 19.97» (с цветовыми кодами §x)
export function parseTick(command, text) {
  const t = String(text).replace(/§./g, '');
  if (command === 'tps') { const m = /:\s*\*?(\d+(?:\.\d+)?)/.exec(t); return m ? Number(m[1]) : null; }
  const lines = t.split('\n').map(l => l.trim()).filter(Boolean);
  const hi = lines.findIndex(l => /\bFPS\b/.test(l));
  if (hi < 0 || !lines[hi + 1]) return null;
  const col = lines[hi].split(/\s+/).indexOf('FPS'), vals = lines[hi + 1].split(/\s+/);
  const v = Number(vals[col]);
  return Number.isFinite(v) && v >= 0 && v < 100000 ? Math.round(v * 100) / 100 : null;
}

// Тикрейт по настройкам хоста. Возвращает { tickrate } или { error }.
export async function tickrate(m, timeoutMs, { env = process.env, fetchImpl } = {}) {
  const g = m.game;
  try {
    if (g?.tick_source === 'exporter') return { tickrate: await scrapeExporter(g.exporter_url, g.exporter_metric, timeoutMs, fetchImpl) };
    if (g?.tick_source === 'rcon') {
      const password = env[g.rcon_password_env];
      if (!password) return { error: `нет пароля RCON в ${g.rcon_password_env}` };
      const v = parseTick(g.rcon_command, await rconCommand({ host: m.target, port: g.rcon_port, password, command: g.rcon_command, timeoutMs }));
      return v === null ? { error: `не удалось разобрать ответ ${g.rcon_command}` } : { tickrate: v };
    }
  } catch (e) { return { error: String(e.message ?? e).slice(0, 120) }; }
  return {};
}
