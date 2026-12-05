// HIDS-lite на стороне хаба: контроль целостности файлов (FIM) и сверка пакетов с базой CVE.
//
// Всё, что прислал агент, — недоверенный ввод: пути и подписи проверяются по строгим шаблонам,
// списки ограничены. Эталон («норма») хранится на сервере и меняется только кнопкой
// «Принять как норму» из админской сессии — агент не может сам себе обновить эталон.

const PATH_RE = /^\/(?!.*\/\.\.?(\/|$))[\w@.+\/-]{1,255}$/;
const SIG_RE = /^[hs]:[a-f\d]{32}$/;
const ECOSYSTEM_RE = /^(Debian:\d{1,2}|Ubuntu:\d\d\.\d\d(:LTS)?)$/;
const PKG_RE = /^[a-z\d][a-z\d+.-]{0,127}$/;
const VER_RE = /^[\w.+:~-]{1,128}$/;

export function sanitizeFim(fim) {
  if (!fim || typeof fim !== 'object' || !Array.isArray(fim.entries)) return null;
  const entries = [];
  const seen = new Set();
  for (const e of fim.entries.slice(0, 300)) {
    if (!Array.isArray(e) || e.length !== 2) continue;
    const [p, sig] = e;
    if (typeof p !== 'string' || typeof sig !== 'string' || !PATH_RE.test(p) || !SIG_RE.test(sig) || seen.has(p)) continue;
    seen.add(p); entries.push([p, sig]);
  }
  const gaps = Array.isArray(fim.gaps) ? [...new Set(fim.gaps.filter(g => typeof g === 'string' && PATH_RE.test(g)))].slice(0, 32) : [];
  return { entries, gaps, source: fim.source === 'helper' ? 'helper' : 'agent' };
}

export function sanitizePackages(pk) {
  if (!pk || typeof pk !== 'object' || !ECOSYSTEM_RE.test(String(pk.ecosystem ?? '')) || !Array.isArray(pk.list)) return null;
  const list = [];
  for (const it of pk.list.slice(0, 5000)) {
    if (Array.isArray(it) && it.length === 2 && typeof it[0] === 'string' && typeof it[1] === 'string' && PKG_RE.test(it[0]) && VER_RE.test(it[1])) list.push([it[0], it[1]]);
  }
  return list.length ? { ecosystem: pk.ecosystem, list } : null;
}

// Файлы, само появление которых — сигнал (классика руткитов и закрепления)
const ALWAYS_ALERT = new Set(['/etc/ld.so.preload']);

// Сравнение с эталоном: изменённые, новые и удалённые файлы. Удаление тоже тревожит:
// пропавший sshd_config.d/hardening.conf — это ослабление защиты.
export function fimDiff(fim, baseline) {
  const out = { changed: [], added: [], removed: [] };
  if (!fim) return out;
  if (!baseline) { out.added = fim.entries.map(([p]) => p).filter(p => ALWAYS_ALERT.has(p)); return out; }
  const now = new Map(fim.entries);
  for (const [p, sig] of now) {
    if (!Object.hasOwn(baseline, p)) out.added.push(p);
    else if (baseline[p] !== sig) out.changed.push(p);
  }
  for (const p of Object.keys(baseline)) if (!now.has(p)) out.removed.push(p);
  return out;
}
export const fimBaseline = fim => Object.fromEntries(fim?.entries ?? []);

// Короткий текст для алерта: максимум 4 пути, остальное — счётчиком
export function fimWarnings(diff) {
  const w = [];
  const fmt = list => `${list.slice(0, 4).join(', ')}${list.length > 4 ? ` и ещё ${list.length - 4}` : ''}`;
  if (diff.changed.length) w.push(`Изменены: ${fmt(diff.changed)}`);
  if (diff.added.length) w.push(`Новые файлы: ${fmt(diff.added)}`);
  if (diff.removed.length) w.push(`Удалены: ${fmt(diff.removed)}`);
  return w;
}

// ---------- CVE через OSV.dev (опционально, CVE_SOURCE=osv) ----------
// Наружу уходят только имена и версии пакетов и название дистрибутива — без имён хостов и IP.
// Ответ OSV — тоже недоверенный: берём только id уязвимостей по шаблону.
const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const VULN_ID_RE = /^[A-Z][A-Z\d]{1,15}-[\w.:-]{1,64}$/;

export class CveScanner {
  constructor(store, { source = 'off', fetchImpl = globalThis.fetch, intervalHours = 12 } = {}) {
    if (!['off', 'osv'].includes(source)) throw Error('CVE_SOURCE must be "off" or "osv".');
    this.store = store; this.source = source; this.fetch = fetchImpl; this.intervalMs = intervalHours * 3600000;
    this.timer = null; this.running = null;
  }
  get enabled() { return this.source === 'osv'; }
  // Инвентарь храним отдельно от проверок: он большой и не нужен в истории каждые 30 с
  inventory(monitorId, pk, now = Date.now()) {
    this.store.setSetting(`cve_inv:${monitorId}`, { ...pk, received_at: now });
  }
  report(monitorId) {
    const inv = this.store.setting(`cve_inv:${monitorId}`);
    const r = this.store.setting(`cve:${monitorId}`);
    return { enabled: this.enabled, ecosystem: inv?.ecosystem ?? null, packages: inv?.list?.length ?? 0, inventory_at: inv?.received_at ?? null, scanned_at: r?.scanned_at ?? null, error: r?.error ?? null, vulnerable: r?.vulnerable ?? [], total: r?.total ?? 0 };
  }
  async scan(monitorId, now = Date.now()) {
    const inv = this.store.setting(`cve_inv:${monitorId}`);
    if (!inv?.list?.length) return null;
    const vulnerable = [];
    let error = null;
    try {
      for (let i = 0; i < inv.list.length; i += 1000) {
        const chunk = inv.list.slice(i, i + 1000);
        const res = await this.fetch(OSV_BATCH, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30000), headers: { 'Content-Type': 'application/json', 'User-Agent': 'StackWatch' },
          body: JSON.stringify({ queries: chunk.map(([name, version]) => ({ package: { name, ecosystem: inv.ecosystem }, version })) }) });
        if (!res.ok) throw Error(`OSV ответил ${res.status}`);
        const data = await res.json();
        const results = Array.isArray(data?.results) ? data.results : [];
        chunk.forEach(([name, version], j) => {
          const ids = (Array.isArray(results[j]?.vulns) ? results[j].vulns : []).map(v => v?.id).filter(id => typeof id === 'string' && VULN_ID_RE.test(id));
          if (ids.length) vulnerable.push({ name, version, ids: [...new Set(ids)].slice(0, 50), count: ids.length });
        });
      }
    } catch (e) { error = String(e.message ?? e).slice(0, 200); }
    vulnerable.sort((a, b) => b.count - a.count);
    const prev = this.store.setting(`cve:${monitorId}`);
    const value = error && prev ? { ...prev, error, scanned_at: now } : { scanned_at: now, error, total: vulnerable.reduce((s, v) => s + v.count, 0), vulnerable: vulnerable.slice(0, 200) };
    this.store.setSetting(`cve:${monitorId}`, value);
    return value;
  }
  // Сканируем хосты, у которых новый инвентарь или старый результат. По одному, без параллели.
  async tick(now = Date.now()) {
    if (!this.enabled || this.running) return;
    this.running = (async () => {
      const hosts = this.store.all().filter(m => m.kind === 'push');
      // Хост удалён — его инвентарь и результаты тоже (без правки обработчика удаления)
      const alive = new Set(hosts.map(m => m.id));
      for (const { key } of this.store.db?.prepare("SELECT key FROM settings WHERE key LIKE 'cve_inv:%' OR key LIKE 'cve:%'").all() ?? []) if (!alive.has(key.slice(key.indexOf(':') + 1))) this.store.db.prepare('DELETE FROM settings WHERE key=?').run(key);
      for (const m of hosts) {
        const inv = this.store.setting(`cve_inv:${m.id}`), r = this.store.setting(`cve:${m.id}`);
        if (inv && (!r || r.scanned_at < inv.received_at || now - r.scanned_at > this.intervalMs)) await this.scan(m.id, now);
      }
    })().finally(() => { this.running = null; });
    return this.running;
  }
  start() { if (this.enabled && !this.timer) { this.timer = setInterval(() => this.tick().catch(() => {}), 600000); this.timer.unref?.(); setTimeout(() => this.tick().catch(() => {}), 30000).unref?.(); } }
  async stop() { clearInterval(this.timer); this.timer = null; if (this.running) await this.running.catch(() => {}); }
}
