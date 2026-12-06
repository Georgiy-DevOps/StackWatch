// Игровая телеметрия от SDK (Unity/Unreal): онлайн (CCU), матчмейкинг, игроки по регионам,
// крэши клиентов. Как телеметрия матча, только в реальном времени.
//
// ДВА уровня доверия — главное решение безопасности:
//  - СЕРВЕР игры (выделенный сервер) подписывает пакеты HMAC серверным ключом. Ключ живёт
//    только на сервере. CCU, матчмейкинг и регионы принимаются только отсюда.
//  - КЛИЕНТ игры — недоверенная среда: любой ключ в билде извлекается за минуты. Поэтому
//    клиентский ключ — публичный идентификатор, а не секрет: он даёт право только присылать
//    крэш-репорты, которые режутся по размеру, частоте, схеме и чистятся от личных данных.
//    Подделанный крэш максимум добавит шум в отчёт, но не изменит CCU и не вызовет действий.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { InputError } from './probe.mjs';
import { verify } from './ingest.mjs';

export const GAME_MAX_BYTES = 16384;
const str = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u0008\u000b-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max) : null;
const int = (v, max) => Number.isInteger(v) && v >= 0 && v <= max ? v : null;
const REGION_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
// Разных отпечатков крэшей на игру: дальше всё складывается в одну запись «прочие».
// Без лимита публичный ключ клиента позволял забить диск уникальными стеками (~600 строк по 8 КБ в час).
export const MAX_FINGERPRINTS = 500;
export const OVERFLOW_FP = 'ffffffffffffffff';

export function sanitizeServerStats(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new InputError('Ожидается объект статистики.');
  const ccu = int(d.ccu, 10_000_000);
  if (ccu === null) throw new InputError('ccu: целое число игроков онлайн.');
  const mm = d.matchmaking && typeof d.matchmaking === 'object' ? { queue: int(d.matchmaking.queue, 1_000_000), wait_ms_p50: int(d.matchmaking.wait_ms_p50, 3_600_000), wait_ms_p95: int(d.matchmaking.wait_ms_p95, 3_600_000), matches_started: int(d.matchmaking.matches_started, 1_000_000) } : null;
  // Регионы — агрегаты (сколько игроков, медианный пинг), а не IP игроков: личных данных нет
  const regions = Array.isArray(d.regions) ? d.regions.slice(0, 64).map(r => ({ region: str(r?.region, 32)?.toLowerCase(), players: int(r?.players, 10_000_000), ping_ms_p50: int(r?.ping_ms_p50, 10_000) })).filter(r => r.region && REGION_RE.test(r.region) && r.players !== null) : [];
  return { ccu, matchmaking: mm, regions, build: str(d.build, 64) };
}

// Чистка крэша от личных данных: пути с именем пользователя, e-mail, IP, длинные токены
export function scrub(text) {
  return String(text ?? '')
    .replace(/([A-Za-z]:\\Users\\)[^\\\s]+/gi, '$1<user>').replace(/(\/(?:home|Users)\/)[^/\s]+/g, '$1<user>')
    // Квантификаторы ограничены: «a.a.a.…» без @ давал квадратичный перебор (ReDoS, ~0,1 с CPU на 16 КБ)
    .replace(/[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+/g, '<email>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '<ip>')
    .replace(/\b[A-Za-z0-9_-]{32,}\b/g, '<token>');
}
export function sanitizeCrash(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new InputError('Ожидается объект крэша.');
  const type = str(d.type, 128);
  if (!type) throw new InputError('type: тип исключения/сигнала.');
  // Сначала режем на строки (40 × 300), потом чистим: объём работы регэкспов ограничен сверху
  const stack = (str(d.stack, 8192) ?? '').split('\n').slice(0, 40).map(l => scrub(l.slice(0, 300))).join('\n');
  return {
    type: scrub(type), message: scrub(str(d.message, 512) ?? ''), stack,
    platform: ['windows', 'linux', 'macos', 'android', 'ios', 'webgl', 'console', 'other'].includes(d.platform) ? d.platform : 'other',
    version: str(d.version, 32)?.replace(/[^\w.+-]/g, '') || 'unknown', engine: ['unity', 'unreal', 'other'].includes(d.engine) ? d.engine : 'other'
  };
}
// Отпечаток: тип + верхние кадры без номеров строк/адресов — одинаковые крэши схлопываются
export function fingerprint(c) {
  const frames = c.stack.split('\n').map(l => l.replace(/0x[\da-f]+/gi, '').replace(/[:(]\d+\)?/g, '').replace(/\s+/g, ' ').trim()).filter(Boolean).slice(0, 5);
  return createHash('sha256').update([c.type, ...frames].join('|')).digest('hex').slice(0, 16);
}

export class GameTelemetry {
  constructor(store, { crashAlert = 20, waitAlertMs = 120000 } = {}) {
    this.store = store; this.crashAlert = crashAlert; this.waitAlertMs = waitAlertMs;
    this.lastTs = new Map(); this.ipHits = new Map(); this.gameHits = new Map(); this.alerted = new Map();
    // Время принятых отчётов за последние 10 минут — для алерта «всплеск крэшей»
    this.recentCrashes = new Map();
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS game_stats(id INTEGER PRIMARY KEY, monitor_id TEXT NOT NULL, ts INTEGER NOT NULL, ccu INTEGER NOT NULL, mm TEXT, regions TEXT);
      CREATE INDEX IF NOT EXISTS game_stats_m ON game_stats(monitor_id, ts);
      CREATE TABLE IF NOT EXISTS game_crashes(monitor_id TEXT NOT NULL, fingerprint TEXT NOT NULL, count INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, sample TEXT NOT NULL, PRIMARY KEY(monitor_id, fingerprint));`);
  }
  keys() { return this.store.setting('game_keys', {}); }
  // Серверный ключ показывается один раз; клиентский — публичный идентификатор
  issueKeys(monitorId) {
    const all = this.keys(), k = { server_key: randomBytes(32).toString('hex'), client_key: `gc_${randomBytes(16).toString('hex')}`, created_at: Date.now() };
    all[monitorId] = k; this.store.setSetting('game_keys', all);
    return k;
  }
  publicInfo(monitorId) { const k = this.keys()[monitorId]; return k ? { configured: true, client_key: k.client_key, created_at: k.created_at } : { configured: false }; }
  forget(monitorId) { const all = this.keys(); delete all[monitorId]; this.store.setSetting('game_keys', all); }

  server(monitorId, { timestamp, signature, raw }, now = Date.now()) {
    const k = this.keys()[monitorId];
    if (!k) throw new InputError('Неверная подпись.', 401);
    const ts = verify({ key: k.server_key, monitorId, timestamp, signature, rawBody: raw, lastPushTs: this.lastTs.get(monitorId) ?? 0, now });
    this.lastTs.set(monitorId, ts);
    let data; try { data = JSON.parse(raw.toString('utf8')); } catch { throw new InputError('Некорректный JSON.'); }
    const s = sanitizeServerStats(data);
    this.store.db.prepare('INSERT INTO game_stats(monitor_id,ts,ccu,mm,regions) VALUES (?,?,?,?,?)').run(monitorId, now, s.ccu, s.matchmaking ? JSON.stringify(s.matchmaking) : null, JSON.stringify(s.regions));
    return s;
  }
  // Частота: на IP 10/мин, на игру 600/час — флуд крэшами не забьёт базу и не утопит хаб
  #limit(map, key, max, windowMs, now) {
    const e = map.get(key) ?? { since: now, n: 0 };
    if (now - e.since > windowMs) { e.since = now; e.n = 0; }
    if (map.size > 10000 && !map.has(key)) { for (const [k2, v] of map) if (now - v.since > windowMs) map.delete(k2); if (map.size > 10000) return false; }
    map.set(key, e); return ++e.n <= max;
  }
  crash(monitorId, clientKey, ip, raw, now = Date.now()) {
    const k = this.keys()[monitorId];
    const given = Buffer.from(String(clientKey ?? '')), expected = Buffer.from(k?.client_key ?? '');
    if (!k || given.length !== expected.length || !timingSafeEqual(given, expected)) throw new InputError('Неизвестная игра.', 401);
    if (!this.#limit(this.ipHits, `${monitorId}|${ip}`, 10, 60000, now) || !this.#limit(this.gameHits, monitorId, 600, 3600000, now)) throw new InputError('Слишком много отчётов.', 429);
    let data; try { data = JSON.parse(raw.toString('utf8')); } catch { throw new InputError('Некорректный JSON.'); }
    let c = sanitizeCrash(data), fp = fingerprint(c);
    const known = this.store.db.prepare('SELECT 1 FROM game_crashes WHERE monitor_id=? AND fingerprint=?').get(monitorId, fp);
    if (!known && this.store.db.prepare('SELECT count(*) n FROM game_crashes WHERE monitor_id=?').get(monitorId).n >= MAX_FINGERPRINTS) {
      fp = OVERFLOW_FP; c = { type: 'overflow', message: `Больше ${MAX_FINGERPRINTS} разных крэшей: новые отпечатки считаются здесь`, stack: '', platform: 'other', version: 'unknown', engine: 'other' };
    }
    this.store.db.prepare('INSERT INTO game_crashes(monitor_id,fingerprint,count,first_seen,last_seen,sample) VALUES (?,?,1,?,?,?) ON CONFLICT(monitor_id,fingerprint) DO UPDATE SET count=count+1,last_seen=excluded.last_seen').run(monitorId, fp, now, now, JSON.stringify(c));
    const times = (this.recentCrashes.get(monitorId) ?? []).filter(t => now - t < 600000);
    times.push(now); this.recentCrashes.set(monitorId, times);
    return fp;
  }

  stats(monitorId, now = Date.now()) {
    const series = this.store.db.prepare('SELECT ts, ccu, mm FROM game_stats WHERE monitor_id=? AND ts>? ORDER BY ts').all(monitorId, now - 86400000).map(r => ({ ts: r.ts, ccu: r.ccu, ...(r.mm ? { wait_ms_p50: JSON.parse(r.mm).wait_ms_p50, queue: JSON.parse(r.mm).queue } : {}) }));
    const last = this.store.db.prepare('SELECT * FROM game_stats WHERE monitor_id=? ORDER BY ts DESC LIMIT 1').get(monitorId);
    const crashes = this.store.db.prepare('SELECT fingerprint, count, first_seen, last_seen, sample FROM game_crashes WHERE monitor_id=? ORDER BY last_seen DESC LIMIT 20').all(monitorId).map(r => ({ ...r, sample: JSON.parse(r.sample) }));
    return { latest: last ? { ts: last.ts, ccu: last.ccu, matchmaking: last.mm ? JSON.parse(last.mm) : null, regions: JSON.parse(last.regions ?? '[]') } : null, series: series.slice(-1440), crashes };
  }
  // Алерты: всплеск крэшей за 10 минут и долгое ожидание в матчмейкинге. Не чаще раза в час на тип.
  evaluate(m, channels, now = Date.now()) {
    const out = [];
    // Считаем именно отчёты за окно. Раньше бралась сумма count по отпечаткам с last_seen в окне:
    // один повтор старого крэша с count=500 давал ложный «всплеск».
    const recent = (this.recentCrashes.get(m.id) ?? []).filter(t => now - t < 600000).length;
    if (this.crashAlert > 0 && recent >= this.crashAlert) out.push(['crash', `Всплеск крэшей клиента: ${recent} отчётов за 10 минут`]);
    const last = this.store.db.prepare('SELECT mm FROM game_stats WHERE monitor_id=? ORDER BY ts DESC LIMIT 1').get(m.id);
    const wait = last?.mm ? JSON.parse(last.mm).wait_ms_p95 : null;
    if (this.waitAlertMs > 0 && wait != null && wait >= this.waitAlertMs) out.push(['mm', `Матчмейкинг: p95 ожидания ${Math.round(wait / 1000)} с`]);
    const fired = [];
    for (const [kind, text] of out) {
      const key = `${m.id}|${kind}`;
      if (now - (this.alerted.get(key) ?? 0) < 3600000) continue;
      this.alerted.set(key, now); fired.push(text);
      if (Array.isArray(channels) && channels.length) this.store.enqueue(m, { id: `${key}|${now}`, type: 'degraded', started_at: now }, text, now, channels);
    }
    return fired;
  }
  prune(days = 7, now = Date.now()) {
    this.store.db.prepare('DELETE FROM game_stats WHERE ts<?').run(now - days * 86400000);
    this.store.db.prepare('DELETE FROM game_crashes WHERE last_seen<?').run(now - 30 * 86400000);
  }
}
