// Интеграция с десктоп-клиентом Gate.
//
// Модель (как отдельный ключ «только для наблюдателя» в мультиплеере): у Gate свой токен
// с единственным правом gate:read. Он видит статус хостов и отпечаток SSH, но не может
// ничего менять, не видит push-ключи, адреса, логины и пароли. Взлом хаба не даёт доступа
// к серверам: креды живут только на компьютере с Gate.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { InputError } from './probe.mjs';

const KEY = 'gate_tokens';
export const MAX_TOKENS = 20;
const TOKEN_RE = /^gate_[a-f\d]{64}$/;
const sha = v => createHash('sha256').update(v).digest('hex');
const clean = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f‪-‮⁦-⁩]/g, '').trim().slice(0, max) : '';

export class GateTokens {
  constructor(store) { this.store = store; }
  #all() { return this.store.setting(KEY, []); }
  // Наружу — без хешей
  list() { return this.#all().map(({ hash, ...t }) => t); }
  create(name) {
    const list = this.#all();
    if (list.length >= MAX_TOKENS) throw new InputError(`Можно выпустить до ${MAX_TOKENS} токенов Gate.`);
    const label = clean(name, 64) || 'Gate';
    const token = `gate_${randomBytes(32).toString('hex')}`;
    const item = { id: randomUUID(), name: label, scope: 'gate:read', created_at: Date.now(), last_used: null, hash: sha(token) };
    this.store.setSetting(KEY, [...list, item]);
    // Сам токен показывается один раз; в базе (и в бэкапах) — только SHA-256
    return { id: item.id, name: label, token };
  }
  revoke(id) {
    const list = this.#all();
    const next = list.filter(t => t.id !== id);
    if (next.length === list.length) throw new InputError('Токен не найден.', 404);
    this.store.setSetting(KEY, next);
  }
  // Проверка Bearer-заголовка. Возвращает запись токена или null.
  verify(header, now = Date.now()) {
    const m = /^Bearer (\S+)$/.exec(String(header ?? ''));
    if (!m || !TOKEN_RE.test(m[1])) return null;
    const want = Buffer.from(sha(m[1]), 'hex');
    const list = this.#all();
    // Сравниваем со всеми записями за постоянное время, без раннего выхода
    let found = null;
    for (const t of list) if (timingSafeEqual(want, Buffer.from(t.hash, 'hex'))) found = t;
    if (!found) return null;
    // last_used пишем не чаще раза в минуту, чтобы опрос Gate не долбил базу
    if (!found.last_used || now - found.last_used > 60000) {
      found.last_used = now;
      this.store.setSetting(KEY, list);
    }
    return found;
  }
}

const STATUS = { up: 'up', degraded: 'up', recovering: 'up', watching: 'up', down: 'down', stale: 'down', pending: 'down', paused: 'paused', maintenance: 'paused' };

// Ответ для Gate: только push-хосты и только безопасные поля.
export function gateHosts(snapshot) {
  return {
    hosts: snapshot.monitors.filter(m => m.kind === 'push').map(m => {
      const mt = m.result?.metrics ?? {};
      return {
        id: m.id,
        name: m.name,
        status: STATUS[m.status] ?? 'unknown',
        ssh_fingerprint: mt.gate?.ssh_fingerprint ?? null,
        // Рабочий стол «есть», если xrdp слушает только loopback (Linux) или это Windows с RDP
        desktop: mt.gate?.rdp === 'loopback' || (mt.platform === 'win32' && mt.gate?.rdp === 'public'),
        cpu: mt.cpu ?? null, mem: mt.ram ?? null, disk: mt.disk ?? null,
        updated_at: m.last_push ? new Date(m.last_push).toISOString() : null
      };
    })
  };
}
