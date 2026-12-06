// Автоснимок процессов при просадке тикрейта — как «чёрный ящик» матча: в момент лага
// сохраняем, что ело CPU на хосте сервера, и кладём краткую выжимку прямо в текст алерта.
//
// Источник — push-агент хоста (поле top в каждом пакете), связанный с игровым сервером через
// game.host_monitor_id. Хаб ничего не запускает на хосте: канал по-прежнему односторонний.
// perf/eBPF сознательно не используем: им нужен root или CAP_PERFMON — агент без привилегий.
export class PerfSnapshots {
  constructor(store, { cooldownMs = 600000, keep = 200 } = {}) {
    this.store = store; this.cooldownMs = cooldownMs; this.keep = keep;
    store.db.exec('CREATE TABLE IF NOT EXISTS perf_snapshots(id INTEGER PRIMARY KEY, monitor_id TEXT NOT NULL, ts INTEGER NOT NULL, reason TEXT NOT NULL, data TEXT NOT NULL); CREATE INDEX IF NOT EXISTS perf_snapshots_m ON perf_snapshots(monitor_id, ts);');
  }
  hostMetrics(hostId, now) {
    const host = hostId ? this.store.get(hostId) : null;
    if (!host || host.kind !== 'push') return null;
    const st = this.store.state(hostId), metrics = st?.result ? JSON.parse(st.result).metrics : null;
    // Снимок старше 2 минут уже не про этот лаг
    if (!metrics || !st.last_push || now - st.last_push > 120000) return null;
    return { name: host.name, cpu: metrics.cpu, ram: metrics.ram, load: metrics.load ?? null, top: metrics.top ?? [] };
  }
  static summary(host) {
    if (!host?.top?.length) return null;
    const p = host.top.slice(0, 3).map(t => `${t.name} ${t.cpu}%`).join(', ');
    const main = host.top[0]?.top_threads?.[0];
    return `top: ${p}${main ? ` · поток ${main.name} ${main.cpu}%` : ''}${typeof host.cpu === 'number' ? ` · CPU хоста ${host.cpu}%` : ''}`;
  }
  // Хук Engine.onResult: вызывается до записи результата, поэтому выжимка попадает в инцидент и алерт
  onResult(m, result, now = Date.now()) {
    const g = m.game, tick = result?.metrics?.game?.tickrate;
    if (m.kind !== 'game' || !g?.tick_warn || typeof tick !== 'number' || tick >= g.tick_warn) return null;
    const last = this.store.db.prepare('SELECT ts, data FROM perf_snapshots WHERE monitor_id=? ORDER BY ts DESC LIMIT 1').get(m.id);
    let host;
    if (last && now - last.ts < this.cooldownMs) host = JSON.parse(last.data).host;
    else {
      host = this.hostMetrics(g.host_monitor_id, now);
      const data = { tickrate: tick, tick_warn: g.tick_warn, players: result.metrics.game.players ?? null, host };
      this.store.db.prepare('INSERT INTO perf_snapshots(monitor_id,ts,reason,data) VALUES (?,?,?,?)').run(m.id, now, `tickrate ${tick} < ${g.tick_warn}`, JSON.stringify(data));
      this.store.db.prepare('DELETE FROM perf_snapshots WHERE monitor_id=? AND id NOT IN (SELECT id FROM perf_snapshots WHERE monitor_id=? ORDER BY ts DESC LIMIT ?)').run(m.id, m.id, this.keep);
    }
    const text = PerfSnapshots.summary(host) ?? (g.host_monitor_id ? 'снимок: агент хоста не на связи' : 'снимок: свяжите сервер с push-агентом хоста');
    result.detail = `${result.detail} · ${text}`.slice(0, 1000);
    if (result.metrics?.game) result.metrics.game.snapshot = text;
    return text;
  }
  list(monitorId, limit = 20) {
    return this.store.db.prepare('SELECT ts, reason, data FROM perf_snapshots WHERE monitor_id=? ORDER BY ts DESC LIMIT ?').all(monitorId, Math.max(1, Math.min(200, limit))).map(r => ({ ts: r.ts, reason: r.reason, ...JSON.parse(r.data) }));
  }
}
