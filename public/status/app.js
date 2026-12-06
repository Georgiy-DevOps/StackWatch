'use strict';
// Публичная статус-страница. Данные приходят с хаба уже обезличенными; здесь — только отображение.
// Весь вывод через textContent/setAttribute: страница работает под CSP с Trusted Types.
const $ = s => document.querySelector(s);
const TEXT = { operational: 'Работает', degraded: 'Есть проблемы', outage: 'Недоступен', maintenance: 'Техработы', unknown: 'Нет данных' };
const OVERALL = { operational: 'Все системы работают', degraded: 'Часть систем работает с проблемами', outage: 'Есть недоступные сервисы', maintenance: 'Идут плановые работы', unknown: 'Нет данных' };
const ok = v => Object.hasOwn(TEXT, v) ? v : 'unknown';
const clip = (v, n) => { const t = String(v ?? ''); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
const pct = v => typeof v === 'number' && Number.isFinite(v) ? `${Math.max(0, Math.min(100, v)).toFixed(2)}%` : '—';
const fmt = iso => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }); };
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined && v !== false && !/^on/i.test(k)) el.setAttribute(k, String(v));
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}
function render(d) {
  document.title = clip(d.title, 60);
  $('#title').textContent = clip(d.title, 60);
  $('#overall').dataset.status = ok(d.overall);
  $('#overall-text').textContent = OVERALL[ok(d.overall)];
  $('#announce').hidden = !d.announcement; $('#announce').textContent = clip(d.announcement, 280);
  const groups = new Map();
  for (const s of (Array.isArray(d.services) ? d.services : []).slice(0, 50)) {
    const g = clip(s.group, 40); if (!groups.has(g)) groups.set(g, []); groups.get(g).push(s);
  }
  $('#services').replaceChildren(...[...groups].map(([g, list]) => h('div', { class: 'group' }, g ? h('h2', {}, g) : null, h('ul', {}, list.map(s => {
    const st = ok(s.status);
    const days = (Array.isArray(s.days) ? s.days : []).slice(0, 7).map(x => h('span', { class: `day ${x.worst ? ok(x.worst) : 'none'}`, title: `${clip(x.date, 10)}: ${x.uptime === null ? 'нет данных' : pct(x.uptime)}` }));
    const players = s.players && Number.isInteger(s.players.online) && Number.isInteger(s.players.max) ? h('span', { class: 'players' }, `${s.players.online}/${s.players.max} игроков`) : null;
    return h('li', { 'data-status': st }, h('div', { class: 'row' }, h('strong', {}, clip(s.label, 60)), players, h('span', { class: 'state' }, h('span', { class: 'dot' }), TEXT[st])),
      h('div', { class: 'row sub' }, h('span', { class: 'days', 'aria-label': 'Последние 7 дней' }, days), h('span', { class: 'uptime' }, `24 ч ${pct(s.uptime_24h)} · 7 дн ${pct(s.uptime_7d)}`)));
  })))));
  const inc = (Array.isArray(d.incidents) ? d.incidents : []).slice(0, 30);
  $('#incidents').replaceChildren(...(inc.length ? inc.map(i => h('li', { class: i.ended_at ? 'resolved' : 'open' },
    h('strong', {}, clip(i.label, 60)), ` · ${i.severity === 'outage' ? 'недоступен' : 'проблемы'} · `, h('time', {}, fmt(i.started_at)), i.ended_at ? ` — ${fmt(i.ended_at)}` : ' — продолжается')) : [h('li', { class: 'none' }, 'Инцидентов не было.')]));
  $('#updated').textContent = `Обновлено ${fmt(d.generated_at)}`;
}
async function load() {
  try {
    const r = await fetch('/status.json', { credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw Error(String(r.status));
    render(await r.json());
  } catch { $('#overall-text').textContent = 'Не удалось получить статус. Повторим через 30 с.'; }
}
load();
setInterval(() => { if (!document.hidden) load(); }, 30000);
