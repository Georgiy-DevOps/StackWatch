// Лёгкий сбор журнала (journald / Windows Event Log) с поиском в карточке хоста.
// Как консоль сервера игры в админке: последние предупреждения и ошибки рядом с графиками,
// без отдельного ELK. Не замена полноценному лог-хранилищу: только priority warning и выше,
// ограниченный объём, хранение RETENTION_DAYS.
//
// Логи — недоверенный ввод и потенциально секреты: агент и хаб (повторно) маскируют пароли,
// токены и ключи; выводятся в Deck только как текст. Сбор выключен, пока не задан AGENT_LOGS=1.
import { InputError } from './probe.mjs';

export const LOG_LINES = 40, LOG_CHARS = 300;
const SECRET_PATTERNS = [
  [/(authorization:\s*(?:bearer|basic)\s+)\S+/gi, '$1<redacted>'],
  [/\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)(\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi, '$1$2<redacted>'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '<aws-key>'],
  [/\b(?:sw|gc)_[a-f\d]{32,64}\b/g, '<stackwatch-token>'],
  [/\b\d{6,}:[A-Za-z0-9_-]{30,}\b/g, '<telegram-token>'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, '<private-key>']
];
export function redact(text) { let s = String(text); for (const [re, to] of SECRET_PATTERNS) s = s.replace(re, to); return s; }

export function sanitizeLogs(list) {
  if (!Array.isArray(list)) return null;
  const out = list.slice(0, LOG_LINES).map(l => ({
    ts: Number.isSafeInteger(l?.ts) && l.ts > 0 ? l.ts : null,
    priority: Number.isInteger(l?.priority) && l.priority >= 0 && l.priority <= 7 ? l.priority : 4,
    unit: typeof l?.unit === 'string' ? l.unit.replace(/[^\w@.:-]/g, '').slice(0, 64) : '',
    message: typeof l?.message === 'string' ? redact(l.message.replace(/[\u0000-\u0008\u000b-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')).slice(0, LOG_CHARS) : ''
  })).filter(l => l.ts && l.message);
  return out.length ? out : null;
}

// Запрос пользователя → безопасное FTS5-выражение: каждое слово — отдельная фраза в кавычках,
// операторы FTS (NEAR, *, :, скобки) не интерпретируются
export function ftsQuery(q) {
  const words = String(q ?? '').normalize('NFKC').match(/[\p{L}\p{N}_.@-]+/gu) ?? [];
  return words.slice(0, 8).map(w => `"${w.replace(/"/g, '')}"`).join(' ');
}

export class HostLogs {
  constructor(store) {
    this.store = store;
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS host_logs(id INTEGER PRIMARY KEY, monitor_id TEXT NOT NULL, ts INTEGER NOT NULL, priority INTEGER NOT NULL, unit TEXT NOT NULL, message TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS host_logs_m ON host_logs(monitor_id, ts);
      CREATE VIRTUAL TABLE IF NOT EXISTS host_logs_fts USING fts5(message, unit, content='host_logs', content_rowid='id', tokenize='unicode61');
      CREATE TRIGGER IF NOT EXISTS host_logs_ai AFTER INSERT ON host_logs BEGIN INSERT INTO host_logs_fts(rowid, message, unit) VALUES (new.id, new.message, new.unit); END;
      CREATE TRIGGER IF NOT EXISTS host_logs_ad AFTER DELETE ON host_logs BEGIN INSERT INTO host_logs_fts(host_logs_fts, rowid, message, unit) VALUES ('delete', old.id, old.message, old.unit); END;`);
  }
  add(monitorId, lines) {
    if (!lines?.length) return 0;
    const insert = this.store.db.prepare('INSERT INTO host_logs(monitor_id,ts,priority,unit,message) VALUES (?,?,?,?,?)');
    this.store.transaction(() => { for (const l of lines) insert.run(monitorId, l.ts, l.priority, l.unit, l.message); });
    // Потолок на хост: скомпрометированный агент не раздует базу
    this.store.db.prepare('DELETE FROM host_logs WHERE monitor_id=? AND id <= (SELECT id FROM host_logs WHERE monitor_id=? ORDER BY id DESC LIMIT 1 OFFSET 20000)').run(monitorId, monitorId);
    return lines.length;
  }
  search(monitorId, { q = '', priority = 7, limit = 100, before = null } = {}) {
    const p = Number.isInteger(priority) && priority >= 0 && priority <= 7 ? priority : 7;
    const n = Math.max(1, Math.min(500, Number(limit) || 100)), until = Number.isSafeInteger(before) ? before : Number.MAX_SAFE_INTEGER;
    const match = ftsQuery(q);
    if (String(q ?? '').length > 200) throw new InputError('Запрос до 200 символов.');
    return match
      ? this.store.db.prepare('SELECT l.ts, l.priority, l.unit, l.message FROM host_logs_fts f JOIN host_logs l ON l.id=f.rowid WHERE host_logs_fts MATCH ? AND l.monitor_id=? AND l.priority<=? AND l.ts<? ORDER BY l.ts DESC LIMIT ?').all(match, monitorId, p, until, n)
      : this.store.db.prepare('SELECT ts, priority, unit, message FROM host_logs WHERE monitor_id=? AND priority<=? AND ts<? ORDER BY ts DESC LIMIT ?').all(monitorId, p, until, n);
  }
  prune(days, now = Date.now()) { this.store.db.prepare('DELETE FROM host_logs WHERE ts<?').run(now - days * 86400000); }
  removeMonitor(id) { this.store.db.prepare('DELETE FROM host_logs WHERE monitor_id=?').run(id); }
}
