// Роли, токены доступа и серверные сессии.
//
// Модель (как права в выделенном сервере игры): наблюдатель смотрит, модератор чинит
// текущий матч (проверить, принять инцидент, пауза, техработы), админ меняет правила.
//  - ACCESS_KEY остаётся «ключом аварийного входа» и всегда даёт admin;
//  - для людей и скриптов выпускаются персональные токены sw_<64 hex> с ролью и сроком;
//  - в базе (и в бэкапах) лежит только SHA-256 токена, сам токен показывается один раз;
//  - отзыв токена сразу убивает все сессии, открытые по нему;
//  - права проверяются по таблице маршрутов с запретом по умолчанию: новый маршрут
//    без записи в таблице доступен только admin.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { InputError } from './probe.mjs';

export const ROLES = ['viewer', 'operator', 'admin'];
const RANK = { viewer: 1, operator: 2, admin: 3 };
export const can = (role, need) => (RANK[role] ?? 0) >= RANK[need];

const KEY = 'access_tokens';
export const MAX_TOKENS = 50;
export const TOKEN_RE = /^sw_[a-f\d]{64}$/;
const sha = v => createHash('sha256').update(v).digest('hex');
const clean = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f‪-‮⁦-⁩]/g, '').trim().slice(0, max) : '';

// Таблица прав. Всё, чего здесь нет, требует admin (deny by default).
const RULES = [
  // viewer: только чтение панели
  ['GET', /^\/api\/snapshot$/, 'viewer'],
  ['GET', /^\/api\/monitors\/[a-f\d-]+\/(history|detail)$/, 'viewer'],
  ['POST', /^\/api\/logout$/, 'viewer'],
  ['GET', /^\/api\/me$/, 'viewer'],
  // operator: дежурный — проверить, принять, приглушить, пауза/техработы (поля ограничены отдельно)
  ['POST', /^\/api\/check$/, 'operator'],
  ['POST', /^\/api\/monitors\/[a-f\d-]+\/check$/, 'operator'],
  ['POST', /^\/api\/monitors\/[a-f\d-]+\/mute$/, 'operator'],
  ['POST', /^\/api\/incidents\/[a-f\d-]+\/ack$/, 'operator'],
  ['PUT', /^\/api\/monitors\/[a-f\d-]+$/, 'operator'],
  ['GET', /^\/api\/notifications\/deliveries$/, 'operator'],
  // Runbooks: запуск — дежурный (с подтверждением), история — все
  ['POST', /^\/api\/monitors\/[a-f\d-]+\/runbooks\/[a-z0-9_-]+$/, 'operator'],
  ['GET', /^\/api\/monitors\/[a-f\d-]+\/runbooks$/, 'viewer'],
  // Чтение данных хоста в окне Deck: снимки процессов, игровая телеметрия
  ['GET', /^\/api\/monitors\/[a-f\d-]+\/snapshots$/, 'viewer'],
  // Журнал хоста содержит IP и имена пользователей (sshd, sudo) — как и аномалии, только дежурный и выше
  ['GET', /^\/api\/monitors\/[a-f\d-]+\/logs$/, 'operator'],
  // Конфиг сервера: внутренние адреса и слабые места настроек — карта для атакующего, только дежурный и выше
  ['GET', /^\/api\/monitors\/[a-f\d-]+\/inventory$/, 'operator'],
  ['GET', /^\/api\/game\/[a-f\d-]+\/telemetry$/, 'viewer'],
  // Аномалии входа содержат IP и имена пользователей — только дежурный и выше
  ['GET', /^\/api\/security\/anomalies$/, 'operator']
];
export function requiredRole(method, pathname) {
  for (const [m, re, role] of RULES) if (m === method && re.test(pathname)) return role;
  return 'admin';
}

// Оператор может менять у хоста только паузу и окно техработ: адрес, пороги и тип —
// это «правила игры», их меняет админ (иначе оператор мог бы, например, навести
// HTTP-проверку на внутренний адрес).
export const OPERATOR_FIELDS = new Set(['enabled', 'maintenance']);
export function limitFields(role, input) {
  if (can(role, 'admin')) return input;
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new InputError('Нужен объект с параметрами сервера.');
  const extra = Object.keys(input).filter(k => !OPERATOR_FIELDS.has(k));
  if (extra.length) throw new InputError(`Роль ${role} может менять только паузу и техработы.`, 403);
  return input;
}

export class AccessTokens {
  constructor(store) { this.store = store; }
  #all() { return this.store.setting(KEY, []); }
  // Наружу — без хешей
  list(now = Date.now()) { return this.#all().map(({ hash, ...t }) => ({ ...t, expired: Boolean(t.expires_at && t.expires_at <= now) })); }
  create(input = {}, now = Date.now()) {
    const list = this.#all().filter(t => !t.expires_at || t.expires_at > now); // просроченные чистим при выпуске
    if (list.length >= MAX_TOKENS) throw new InputError(`Можно выпустить до ${MAX_TOKENS} токенов.`);
    const role = input.role;
    if (!ROLES.includes(role)) throw new InputError('Роль: viewer, operator или admin.');
    const days = input.days === undefined || input.days === null || input.days === '' ? 90 : Number(input.days);
    if (!Number.isInteger(days) || days < 0 || days > 365) throw new InputError('Срок: от 0 (бессрочно) до 365 дней.');
    const name = clean(input.name, 64) || role;
    const token = `sw_${randomBytes(32).toString('hex')}`;
    const item = { id: randomUUID(), name, role, created_at: now, expires_at: days ? now + days * 86400000 : null, last_used: null, hash: sha(token) };
    this.store.setSetting(KEY, [...list, item]);
    return { id: item.id, name, role, expires_at: item.expires_at, token };
  }
  revoke(id) {
    const list = this.#all();
    const next = list.filter(t => t.id !== id);
    if (next.length === list.length) throw new InputError('Токен не найден.', 404);
    this.store.setSetting(KEY, next);
  }
  // Токен с таким id существует и не истёк (для сессий, открытых по нему)
  active(id, now = Date.now()) { return this.#all().some(t => t.id === id && (!t.expires_at || t.expires_at > now)); }
  // Проверка секрета. Возвращает запись (без хеша) или null. Сравнение со всеми записями
  // за постоянное время, без раннего выхода.
  verify(secret, now = Date.now()) {
    if (typeof secret !== 'string' || !TOKEN_RE.test(secret)) return null;
    const want = Buffer.from(sha(secret), 'hex');
    const list = this.#all();
    let found = null;
    for (const t of list) if (timingSafeEqual(want, Buffer.from(t.hash, 'hex'))) found = t;
    if (!found || (found.expires_at && found.expires_at <= now)) return null;
    if (!found.last_used || now - found.last_used > 60000) { found.last_used = now; this.store.setSetting(KEY, list); }
    const { hash, ...safe } = found;
    return safe;
  }
}

// Серверные сессии: в памяти лежит только SHA-256 cookie. Выход, отзыв токена и перезапуск
// действительно гасят доступ (в отличие от stateless-cookie). У каждой сессии есть
// отдельный sid для списка и отзыва — по нему cookie восстановить нельзя.
export class Sessions {
  constructor({ ttl = 43200000, max = 1000 } = {}) { this.ttl = ttl; this.max = max; this.map = new Map(); }
  #prune(now) { for (const [id, s] of this.map) if (s.expires <= now) this.map.delete(id); }
  create({ role, token_id = null, label = '', ip = '' }, now = Date.now()) {
    this.#prune(now);
    // При переполнении вытесняем самые старые, а не блокируем вход всем
    while (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    const token = randomBytes(32).toString('hex');
    this.map.set(sha(token), { sid: randomUUID(), role, token_id, label: clean(label, 64), ip: clean(String(ip ?? ''), 64), created_at: now, last_seen: now, expires: now + this.ttl });
    return token;
  }
  get(token, now = Date.now()) {
    if (!/^[a-f\d]{64}$/.test(String(token ?? ''))) return null;
    const id = sha(token), s = this.map.get(id);
    if (!s) return null;
    if (s.expires <= now) { this.map.delete(id); return null; }
    s.last_seen = now;
    return s;
  }
  // Удаление по SHA-256 cookie (так его считает server.mjs при выходе)
  delete(hashId) { return this.map.delete(hashId); }
  revoke(sid) { for (const [id, s] of this.map) if (s.sid === sid) { this.map.delete(id); return true; } return false; }
  revokeWhere(fn) { let n = 0; for (const [id, s] of this.map) if (fn(s)) { this.map.delete(id); n++; } return n; }
  list(currentSid = null, now = Date.now()) {
    this.#prune(now);
    return [...this.map.values()].map(({ expires, ...s }) => ({ ...s, expires_at: expires, current: s.sid === currentSid })).sort((a, b) => b.last_seen - a.last_seen);
  }
}
