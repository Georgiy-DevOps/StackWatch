// Метрики самого хаба: «кто сторожит сторожа». Как профайлер кадра в движке — смотрим не на
// игру (хосты), а на сам рендер-цикл: задержку приёма, очередь алертов, размер базы.
// Отдаются в формате Prometheus на /metrics (тот же ключ наблюдателя, что и /healthz).
import { statSync } from 'node:fs';

const BUCKETS = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1];
const WINDOW = 300000;

export class HubMetrics {
  constructor(store, databasePath, { backups = null, dbWarnBytes = 1024 * 1024 * 1024 } = {}) {
    this.store = store; this.databasePath = databasePath; this.backups = backups; this.dbWarnBytes = dbWarnBytes;
    this.ingest = { accepted: 0, rejected: 0, buckets: BUCKETS.map(() => 0), sum: 0, count: 0 };
    this.recent = []; // [ts, ok] за последние 5 минут — для предупреждения о всплеске отказов
  }
  // Вызывается по 'finish' ответа на /api/ingest/*: статус и время обработки
  observeIngest(status, seconds, now = Date.now()) {
    const ok = status >= 200 && status < 300;
    this.ingest[ok ? 'accepted' : 'rejected']++;
    this.ingest.sum += seconds; this.ingest.count++;
    BUCKETS.forEach((b, i) => { if (seconds <= b) this.ingest.buckets[i]++; });
    this.recent.push([now, ok]);
    while (this.recent.length && (this.recent[0][0] < now - WINDOW || this.recent.length > 10000)) this.recent.shift();
  }
  dbBytes() { let total = 0; for (const suffix of ['', '-wal', '-shm']) { try { total += statSync(this.databasePath + suffix).size; } catch { /* нет файла */ } } return total; }
  outbox(now = Date.now()) {
    const row = this.store.db.prepare("SELECT count(*) pending, sum(attempts>=5) failed, min(json_extract(payload,'$.timestamp')) oldest FROM outbox WHERE sent_at IS NULL AND cancelled_at IS NULL").get();
    const oldest = row.oldest ? Date.parse(row.oldest) : null;
    return { pending: row.pending ?? 0, failed: row.failed ?? 0, oldest_age_seconds: oldest ? Math.max(0, Math.round((now - oldest) / 1000)) : 0 };
  }
  // Предупреждения не делают хаб «упавшим» (/healthz остаётся 200), но наблюдатель о них сообщит
  warnings(now = Date.now()) {
    const out = [], box = this.outbox(now);
    if (box.failed > 0) out.push(`outbox_failed:${box.failed}`);
    else if (box.pending > 0 && box.oldest_age_seconds > 900) out.push('outbox_stuck');
    const b = this.backups?.status();
    if (b && b.last_success && now - b.last_success > (b.interval_hours * 2 + 1) * 3600000) out.push('backup_stale');
    if (b?.error) out.push('backup_failed');
    if (this.dbBytes() > this.dbWarnBytes) out.push('db_large');
    const recent = this.recent.filter(r => r[0] >= now - WINDOW), bad = recent.filter(r => !r[1]).length;
    if (recent.length >= 10 && bad / recent.length > 0.5) out.push('ingest_rejections');
    return out;
  }
  prometheus({ engine, now = Date.now() }) {
    const lines = [];
    const metric = (name, type, help, samples) => { lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`); for (const [labels, v] of samples) lines.push(`${name}${labels} ${Number.isFinite(v) ? v : 0}`); };
    const monitors = this.store.all(), snap = this.store.snapshot(now);
    const down = snap.monitors.filter(m => m.enabled && ['down', 'degraded'].includes(m.status)).length;
    const box = this.outbox(now), b = this.backups?.status() ?? {};
    metric('stackwatch_up', 'gauge', 'Engine is running', [['', engine.running ? 1 : 0]]);
    metric('stackwatch_engine_tick_lag_seconds', 'gauge', 'Seconds since last engine tick', [['', engine.lastTick ? (now - engine.lastTick) / 1000 : -1]]);
    metric('stackwatch_monitors', 'gauge', 'Monitors by state', [['{state="total"}', monitors.length], ['{state="enabled"}', monitors.filter(m => m.enabled).length], ['{state="problem"}', down]]);
    metric('stackwatch_ingest_requests_total', 'counter', 'Agent ingest requests', [['{result="accepted"}', this.ingest.accepted], ['{result="rejected"}', this.ingest.rejected]]);
    lines.push('# HELP stackwatch_ingest_duration_seconds Ingest processing time', '# TYPE stackwatch_ingest_duration_seconds histogram');
    BUCKETS.forEach((bucket, i) => lines.push(`stackwatch_ingest_duration_seconds_bucket{le="${bucket}"} ${this.ingest.buckets[i]}`));
    lines.push(`stackwatch_ingest_duration_seconds_bucket{le="+Inf"} ${this.ingest.count}`, `stackwatch_ingest_duration_seconds_sum ${this.ingest.sum.toFixed(6)}`, `stackwatch_ingest_duration_seconds_count ${this.ingest.count}`);
    metric('stackwatch_db_bytes', 'gauge', 'SQLite size including WAL', [['', this.dbBytes()]]);
    metric('stackwatch_outbox_pending', 'gauge', 'Undelivered notifications', [['', box.pending]]);
    metric('stackwatch_outbox_failed', 'gauge', 'Notifications that exhausted retries', [['', box.failed]]);
    metric('stackwatch_outbox_oldest_age_seconds', 'gauge', 'Age of oldest undelivered notification', [['', box.oldest_age_seconds]]);
    metric('stackwatch_backup_last_success_timestamp_seconds', 'gauge', 'Last successful backup', [['', b.last_success ? Math.floor(b.last_success / 1000) : 0]]);
    metric('stackwatch_watchdog_last_seen_timestamp_seconds', 'gauge', 'Last /healthz call by the observer', [['', Math.floor((this.store.setting('watchdog_last_seen') ?? 0) / 1000)]]);
    return lines.join('\n') + '\n';
  }
}

// Dead man's switch во внешнем сервисе (healthchecks.io, Uptime Kuma push, свой URL):
// хаб пингует URL, только пока исправен. Тишина = тревога у внешнего сервиса, даже если
// упала и машина наблюдателя. Секрет — в самом URL, поэтому он не логируется.
export function startHeartbeat({ url, seconds = 60, healthy, fetchImpl = fetch }) {
  if (!url) return null;
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.username || u.password) throw Error('HEARTBEAT_URL must be an https:// URL without embedded credentials.');
  const ping = async () => {
    if (!healthy()) return;
    try { await fetchImpl(u, { method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10000), headers: { 'User-Agent': 'StackWatch-Heartbeat' } }); }
    catch { console.error('Heartbeat: внешний сервис недоступен.'); }
  };
  const timer = setInterval(ping, Math.max(15, Math.min(3600, seconds)) * 1000);
  timer.unref?.(); ping();
  return { ping, stop: () => clearInterval(timer) };
}
