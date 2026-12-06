// Runbooks: действие у алерта («перезапустить службу») с подтверждением, ролью operator и аудитом.
//
// Это сознательное ослабление принципа «агент ничего не выполняет», поэтому рамки жёсткие:
//  - на хосте есть ЛОКАЛЬНЫЙ allowlist (/etc/stackwatch-agent/runbooks.json): имя → systemd-юнит.
//    Хаб присылает только ИМЯ, команду и юнит знает лишь хост. Взломанный хаб может максимум
//    перезапустить уже разрешённую на хосте службу — не выполнить произвольную команду;
//  - на Linux права даёт polkit-правило «restart только этих юнитов» для пользователя агента;
//  - команда подписана ключом хоста (HMAC), живёт 120 с и выполняется один раз;
//  - канал прежний: агент сам забирает команду в ответе на свой пакет, входящих портов нет;
//  - кто, когда и что запустил — и итог выполнения — пишутся в неизменяемый журнал аудита.
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { InputError } from './probe.mjs';

export const RUNBOOK_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const COMMAND_TTL = 120000, JOB_TTL = 300000;
const clean = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max) : null;

export const commandString = (monitorId, c) => `cmd-v1:${monitorId}:${c.id}:${c.runbook}:${c.issued_at}`;
export const signCommand = (key, monitorId, c) => createHmac('sha256', key).update(commandString(monitorId, c)).digest('hex');
export function verifyCommand(key, monitorId, c, now = Date.now()) {
  if (!c || typeof c !== 'object' || !/^[a-f\d-]{36}$/.test(String(c.id)) || !RUNBOOK_RE.test(String(c.runbook)) || !Number.isSafeInteger(c.issued_at) || !/^[a-f\d]{64}$/.test(String(c.sig))) return false;
  if (Math.abs(now - c.issued_at) > COMMAND_TTL) return false;
  return timingSafeEqual(Buffer.from(signCommand(key, monitorId, c), 'hex'), Buffer.from(c.sig, 'hex'));
}

export function sanitizeRunbooks(data) {
  const out = {};
  if (Array.isArray(data?.runbooks)) out.runbooks = [...new Set(data.runbooks.filter(n => typeof n === 'string' && RUNBOOK_RE.test(n)))].slice(0, 20);
  if (Array.isArray(data?.runbook_results)) out.runbook_results = data.runbook_results.slice(0, 10).filter(r => /^[a-f\d-]{36}$/.test(String(r?.id))).map(r => ({ id: r.id, ok: r.ok === true, code: Number.isInteger(r.code) ? r.code : null, detail: clean(r.detail, 200) ?? '' }));
  return out;
}

export class Runbooks {
  constructor(store, audit) {
    this.store = store; this.audit = audit;
    store.db.exec('CREATE TABLE IF NOT EXISTS runbook_jobs(id TEXT PRIMARY KEY, monitor_id TEXT NOT NULL, runbook TEXT NOT NULL, requested_by TEXT NOT NULL, requested_at INTEGER NOT NULL, delivered_at INTEGER, finished_at INTEGER, status TEXT NOT NULL, detail TEXT); CREATE INDEX IF NOT EXISTS runbook_jobs_m ON runbook_jobs(monitor_id, requested_at);');
  }
  advertised(m) { try { return JSON.parse(this.store.state(m.id)?.result ?? 'null')?.metrics?.runbooks ?? []; } catch { return []; } }
  expire(now = Date.now()) {
    this.store.db.prepare("UPDATE runbook_jobs SET status='expired',finished_at=? WHERE status IN ('pending','delivered') AND requested_at<?").run(now, now - JOB_TTL);
  }
  // Запрос из панели. confirm — имя runbook, введённое повторно (защита от случайного клика и CSRF-подобных ошибок)
  request(m, name, actor, confirm, now = Date.now()) {
    if (!m || m.kind !== 'push') throw new InputError('Runbooks доступны только для push-агентов.', 404);
    if (!RUNBOOK_RE.test(name)) throw new InputError('Некорректное имя runbook.');
    if (!this.advertised(m).includes(name)) throw new InputError('Хост не объявлял такой runbook (нет в его локальном allowlist).', 409);
    if (confirm !== name) throw new InputError('Подтвердите действие: повторите имя runbook.', 422);
    this.expire(now);
    if (this.store.db.prepare("SELECT 1 FROM runbook_jobs WHERE monitor_id=? AND status IN ('pending','delivered')").get(m.id)) throw new InputError('На хосте уже выполняется действие. Дождитесь результата.', 409);
    const id = randomUUID();
    this.store.db.prepare("INSERT INTO runbook_jobs(id,monitor_id,runbook,requested_by,requested_at,status) VALUES (?,?,?,?,?,'pending')").run(id, m.id, name, JSON.stringify({ role: actor?.role, label: actor?.label, sid: actor?.sid?.slice(0, 8) }), now);
    return { id, runbook: name, status: 'pending' };
  }
  // После приёма пакета: принять отчёты агента и выдать следующую команду (один раз)
  afterIngest(m, metrics, now = Date.now()) {
    for (const r of metrics.runbook_results ?? []) {
      const job = this.store.db.prepare("SELECT * FROM runbook_jobs WHERE id=? AND monitor_id=? AND status='delivered'").get(r.id, m.id);
      if (!job) continue;
      this.store.db.prepare('UPDATE runbook_jobs SET status=?,finished_at=?,detail=? WHERE id=?').run(r.ok ? 'ok' : 'failed', now, r.detail, r.id);
      this.audit?.record({ actor: { via: 'agent', label: m.name }, action: `runbook ${job.runbook}`, target: m.id, status: r.ok ? 200 : 500, detail: { job: job.id, code: r.code, requested_by: JSON.parse(job.requested_by) } });
    }
    this.expire(now);
    if (!m.push_key) return null;
    const job = this.store.db.prepare("SELECT * FROM runbook_jobs WHERE monitor_id=? AND status='pending' ORDER BY requested_at LIMIT 1").get(m.id);
    if (!job) return null;
    this.store.db.prepare("UPDATE runbook_jobs SET status='delivered',delivered_at=? WHERE id=?").run(now, job.id);
    const c = { id: job.id, runbook: job.runbook, issued_at: now };
    return { ...c, sig: signCommand(m.push_key, m.id, c) };
  }
  list(monitorId) { return this.store.db.prepare('SELECT * FROM runbook_jobs WHERE monitor_id=? ORDER BY requested_at DESC LIMIT 20').all(monitorId).map(j => ({ ...j, requested_by: JSON.parse(j.requested_by) })); }
}
