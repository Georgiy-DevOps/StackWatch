// Неизменяемый журнал действий в панели — хеш-цепочка (как в Gate).
//
// Каждая запись содержит SHA-256 предыдущей: изменить или удалить запись из середины
// незаметно нельзя — проверка цепочки укажет первую битую. Триггеры SQLite запрещают
// UPDATE/DELETE штатными средствами. От злоумышленника с полным доступом к файлу базы
// (он может пересчитать всю цепочку) защищают «якоря»: голова цепочки регулярно уходит
// за пределы базы — в журнал systemd/docker и в AUDIT_ANCHOR_FILE (append-only).
// Тела запросов НЕ пишутся: в них бывают токены и пароли. Только кто, что, над чем, итог.
import { createHash } from 'node:crypto';
import { appendFileSync } from 'node:fs';

const GENESIS = '0'.repeat(64);
const UUID_RE = /[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}/g;
const clean = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max) : null;

export function entryHash(prev, e) {
  // Канонический порядок полей: хэш не зависит от порядка ключей в JSON
  return createHash('sha256').update(JSON.stringify([prev, e.seq, e.ts, e.actor, e.action, e.target, e.status, e.detail])).digest('hex');
}

export class AuditLog {
  constructor(store, { anchorFile = '', anchorEvery = 50, log = console.log } = {}) {
    this.store = store; this.anchorFile = anchorFile; this.anchorEvery = anchorEvery; this.log = log;
    this.loginFailures = { hour: 0, count: 0 };
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS audit_log(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, status INTEGER NOT NULL, detail TEXT, prev TEXT NOT NULL, hash TEXT NOT NULL);
      CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;`);
  }
  head() { return this.store.db.prepare('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1').get() ?? { seq: 0, hash: GENESIS }; }

  record({ actor, action, target = null, status, detail = null, ts = Date.now() }) {
    const a = { role: clean(actor?.role, 16), via: clean(actor?.via, 16), label: clean(actor?.label, 64), token_id: clean(actor?.token_id, 36), sid: clean(actor?.sid, 8), ip: clean(actor?.ip, 64) };
    for (const k of Object.keys(a)) if (a[k] == null) delete a[k];
    return this.store.transaction(() => {
      const prev = this.head();
      const e = { seq: prev.seq + 1, ts, actor: JSON.stringify(a), action: clean(action, 128), target: clean(target, 64), status: Number(status) || 0, detail: detail == null ? null : JSON.stringify(detail).slice(0, 1024) };
      e.hash = entryHash(prev.hash, e);
      this.store.db.prepare('INSERT INTO audit_log(seq,ts,actor,action,target,status,detail,prev,hash) VALUES (?,?,?,?,?,?,?,?,?)').run(e.seq, e.ts, e.actor, e.action, e.target, e.status, e.detail, prev.hash, e.hash);
      if (e.seq % this.anchorEvery === 0) this.anchor(e);
      return e;
    });
  }
  anchor(e = this.head()) {
    if (!e.seq) return null;
    const line = `stackwatch-audit-anchor seq=${e.seq} hash=${e.hash} ts=${new Date().toISOString()}`;
    this.log(line);
    if (this.anchorFile) { try { appendFileSync(this.anchorFile, line + '\n', { mode: 0o600 }); } catch { this.log('Audit: не удалось записать якорь в AUDIT_ANCHOR_FILE.'); } }
    return line;
  }

  // Действие из HTTP-запроса: путь без UUID (они уходят в target), без query и тела
  fromRequest({ method, pathname, status, actor }) {
    const ids = pathname.match(UUID_RE) ?? [];
    if (pathname === '/api/login' && status >= 400) {
      // Неудачные входы ограничиваем: перебор с тысячи IP не должен раздувать неизменяемый журнал
      const hour = Math.floor(Date.now() / 3600000);
      if (this.loginFailures.hour !== hour) this.loginFailures = { hour, count: 0 };
      if (++this.loginFailures.count > 200) return null;
    }
    return this.record({ actor, action: `${method} ${pathname.replace(UUID_RE, ':id')}`, target: ids.at(-1) ?? null, status });
  }

  list({ before = Number.MAX_SAFE_INTEGER, limit = 100 } = {}) {
    return this.store.db.prepare('SELECT * FROM audit_log WHERE seq < ? ORDER BY seq DESC LIMIT ?').all(before, Math.max(1, Math.min(500, limit)))
      .map(r => ({ ...r, actor: JSON.parse(r.actor), detail: r.detail ? JSON.parse(r.detail) : null }));
  }
  // Полная проверка цепочки. anchor — {seq, hash} из внешнего журнала: цепочка обязана его содержать
  verify(anchor = null) {
    let prev = GENESIS, count = 0, expected = 1;
    for (const r of this.store.db.prepare('SELECT * FROM audit_log ORDER BY seq').iterate()) {
      if (r.seq !== expected || r.prev !== prev || entryHash(prev, r) !== r.hash) return { ok: false, count, broken_at: r.seq };
      if (anchor && r.seq === anchor.seq && r.hash !== anchor.hash) return { ok: false, count, broken_at: r.seq, reason: 'anchor_mismatch' };
      prev = r.hash; count++; expected++;
    }
    if (anchor && anchor.seq > count) return { ok: false, count, broken_at: count + 1, reason: 'truncated' };
    return { ok: true, count, head: prev };
  }
}
