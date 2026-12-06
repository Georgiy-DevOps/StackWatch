// Публичная статус-страница для игроков.
//
// Модель (как публичный браузер серверов в игре против RCON-панели): наружу видно только то,
// что админ явно вынес на витрину, и только под публичным именем.
//  - список сервисов — allowlist: хост попадает на страницу, только если его добавили в конфиг;
//  - наружу идут только публичная подпись, статус, аптайм и (по желанию) онлайн игроков;
//    внутреннее имя, адрес, порт, детали ошибок, метрики и окружение не отдаются никогда;
//  - payload собирается отдельной функцией из явно перечисленных полей (не «всё минус секреты»);
//  - ответ кэшируется на 15 с: тысяча игроков с F5 не превращается в тысячу SQL-запросов.
import { InputError } from './probe.mjs';
import { inMaintenance } from './maintenance.mjs';

const KEY = 'status_page';
export const MAX_ITEMS = 50;
const clean = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f‪-‮⁦-⁩]/g, '').trim().slice(0, max) : '';
const DEFAULTS = { enabled: false, title: 'Статус серверов', announcement: '', items: [] };

export function validateStatusConfig(input, monitors) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new InputError('Нужен объект настроек статус-страницы.');
  const ids = new Set(monitors.map(m => m.id));
  const title = clean(input.title, 60) || DEFAULTS.title;
  const announcement = clean(input.announcement, 280);
  if (!Array.isArray(input.items ?? [])) throw new InputError('items: список сервисов.');
  const items = [], seen = new Set();
  for (const it of (input.items ?? []).slice(0, MAX_ITEMS + 1)) {
    if (items.length >= MAX_ITEMS) throw new InputError(`На странице до ${MAX_ITEMS} сервисов.`);
    const id = String(it?.monitor_id ?? '');
    if (!ids.has(id)) throw new InputError('В списке есть несуществующий хост.');
    if (seen.has(id)) continue;
    const label = clean(it.label, 60);
    // Публичное имя обязательно: внутреннее имя хоста по умолчанию наружу не попадает
    if (!label) throw new InputError('Для каждого сервиса укажите публичное название.');
    seen.add(id);
    items.push({ monitor_id: id, label, group: clean(it.group, 40), show_players: it.show_players === true });
  }
  return { enabled: input.enabled === true, title, announcement, items };
}

const STATUS = { up: 'operational', recovering: 'operational', watching: 'operational', degraded: 'degraded', down: 'outage', stale: 'outage', pending: 'operational', maintenance: 'maintenance', paused: 'maintenance', unknown: 'unknown' };

export class StatusPage {
  constructor(store, { cacheMs = 15000 } = {}) { this.store = store; this.cacheMs = cacheMs; this.cache = null; }
  config() { return { ...DEFAULTS, ...this.store.setting(KEY, {}) }; }
  save(input) {
    const value = validateStatusConfig(input, this.store.all());
    this.store.setSetting(KEY, value);
    this.cache = null;
    return value;
  }
  // Публичный ответ. null — страница выключена (сервер отвечает 404, не раскрывая, что она есть).
  payload(now = Date.now()) {
    if (this.cache && now - this.cache.at < this.cacheMs) return this.cache.value;
    const cfg = this.config();
    const value = cfg.enabled ? this.#build(cfg, now) : null;
    this.cache = { at: now, value };
    return value;
  }
  #build(cfg, now) {
    const db = this.store.db;
    const monitors = new Map(this.store.all().map(m => [m.id, m]));
    const day = 86400000, from7 = Math.floor(now / day) * day - 6 * day;
    const services = [], incidents = [];
    cfg.items.forEach((it, index) => {
      const m = monitors.get(it.monitor_id);
      if (!m) return; // хост удалён — молча убираем с витрины
      const st = this.store.state(m.id);
      const stale = m.enabled && st?.last_checked && now - st.last_checked > Math.max(30000, m.interval_seconds * 3000 + m.timeout_ms);
      const raw = !m.enabled ? 'paused' : inMaintenance(m, now) ? 'maintenance' : stale ? 'stale' : st?.status ?? 'unknown';
      const ratio = since => { const r = db.prepare('SELECT COUNT(*) total,SUM(healthy) good FROM checks WHERE monitor_id=? AND ts>=? AND suppressed=0').get(m.id, since); return r.total ? Math.round(r.good / r.total * 10000) / 100 : null; };
      const bins = db.prepare("SELECT CAST((ts-?)/? AS INTEGER) d,COUNT(*) total,SUM(healthy) good,MAX(CASE WHEN status='down' THEN 2 WHEN status='degraded' THEN 1 ELSE 0 END) worst FROM checks WHERE monitor_id=? AND ts>=? AND suppressed=0 GROUP BY d").all(from7, day, m.id, from7);
      const days = Array.from({ length: 7 }, (_, i) => { const b = bins.find(x => x.d === i); return { date: new Date(from7 + i * day).toISOString().slice(0, 10), uptime: b?.total ? Math.round(b.good / b.total * 10000) / 100 : null, worst: b ? ['operational', 'degraded', 'outage'][b.worst] : null }; });
      const svc = { id: `s${index + 1}`, label: it.label, group: it.group, status: STATUS[raw] ?? 'unknown', uptime_24h: ratio(now - day), uptime_7d: ratio(from7), days };
      // Онлайн — только для игровых, только если админ разрешил, только два числа
      if (it.show_players && m.kind === 'game') {
        const g = st?.result ? JSON.parse(st.result)?.metrics?.game : null;
        if (g && Number.isInteger(g.players) && Number.isInteger(g.max_players)) svc.players = { online: g.players, max: g.max_players };
      }
      services.push(svc);
      // Инциденты без текста ошибки: только «что», «насколько» и «когда»
      for (const i of db.prepare('SELECT severity,started_at,ended_at FROM incidents WHERE monitor_id=? AND (ended_at IS NULL OR ended_at>=?) ORDER BY started_at DESC LIMIT 10').all(m.id, from7)) {
        incidents.push({ service: svc.id, label: it.label, severity: i.severity === 'down' ? 'outage' : 'degraded', started_at: new Date(i.started_at).toISOString(), ended_at: i.ended_at ? new Date(i.ended_at).toISOString() : null });
      }
    });
    incidents.sort((a, b) => (a.ended_at === null) - (b.ended_at === null) || b.started_at.localeCompare(a.started_at));
    const rank = { outage: 3, degraded: 2, maintenance: 1, operational: 0, unknown: 0 };
    const worst = services.reduce((w, s) => rank[s.status] > rank[w] ? s.status : w, 'operational');
    return { title: cfg.title, announcement: cfg.announcement, generated_at: new Date(now).toISOString(), overall: services.length ? worst : 'unknown', services, incidents: incidents.slice(0, 30) };
  }
}
