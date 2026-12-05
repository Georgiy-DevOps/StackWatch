'use strict';
// StackWatch · Command Deck — тактический интерфейс мониторинга.
// Безопасность: данные агентов считаются недоверенными. Весь вывод идёт через
// textContent / setAttribute, HTML-синки (inner/outer HTML) не используются — поэтому страница
// работает под CSP с require-trusted-types-for 'script' (любой HTML-sink
// упадёт с ошибкой вместо XSS). Числа зажимаются в диапазон перед попаданием в CSS.
// Изменяющие запросы идут только fetch'ем same-origin: сервер сверяет заголовок Origin (CSRF).

const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const SVG = 'http://www.w3.org/2000/svg';

// Безопасный конструктор DOM: строки — только как текст, атрибуты — через setAttribute.
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    // Обработчики событий и javascript:-ссылки через этот хелпер не пропускаем.
    if (/^on/i.test(k)) throw Error('event attrs forbidden');
    if (k === 'href' && !/^(\/|https?:)/.test(String(v))) continue;
    el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}
function s(tag, attrs = {}) { const el = document.createElementNS(SVG, tag); for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v)); return el; }

// Обрезка длинных строк от агента: защита вёрстки и от «простыней» в логе.
const clip = (v, n = 64) => { const t = String(v ?? ''); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
const pct = v => (typeof v === 'number' && Number.isFinite(v)) ? Math.min(100, Math.max(0, v)) : null;
const level = (v, warn = 90) => v === null ? 'none' : v >= warn ? 'crit' : v >= warn - 15 ? 'warn' : 'ok';
const fmtTime = ts => ts ? new Date(ts).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }) : '—';
const ago = ms => { const m = Math.max(0, Math.round(ms / 60000)); return m < 60 ? `${m} мин` : m < 1440 ? `${Math.floor(m / 60)} ч ${m % 60} мин` : `${Math.floor(m / 1440)} дн.`; };
const isId = v => /^[a-f\d-]{1,64}$/i.test(String(v ?? '')); // id из snapshot перед вставкой в URL
const LABEL = { up: 'В строю', down: 'Недоступен', degraded: 'Внимание', pending: 'Проверяем', unknown: 'Ждём данные', paused: 'Пауза', stale: 'Нет данных', maintenance: 'Техработы', recovering: 'Восстановление', watching: 'Наблюдаем' };
const BAD = new Set(['down', 'degraded', 'pending', 'stale', 'watching']);
const RUNNING = new Set(['running', 'active']);

// ОС: из метрик агента (platform), иначе — эвристика по имени. Только whitelist значений.
function osOf(m) {
  const p = String(m.result?.metrics?.platform ?? '').toLowerCase();
  if (p === 'win32') return 'windows';
  if (p === 'linux') return 'linux';
  return /win/i.test(m.name) ? 'windows' : ['agent', 'push'].includes(m.kind) ? 'linux' : 'net';
}

let state = null, demo = false, filter = 'all';

// ── Сеть ─────────────────────────────────────────────
class AuthError extends Error {}
async function api(url, options = {}) {
  const r = await fetch(url, { ...options, credentials: 'same-origin', headers: { Accept: 'application/json', ...(options.body ? { 'Content-Type': 'application/json' } : {}) }, signal: AbortSignal.timeout(10000) });
  let data = {}; try { data = await r.json(); } catch { /* пустой ответ */ }
  if (r.status === 401) throw new AuthError(data.error || 'Нужен вход');
  if (!r.ok) throw Error(clip(data.error || `HTTP ${r.status}`, 160));
  return data;
}
async function load() {
  if (new URLSearchParams(location.search).has('demo')) return useDemo('Демо-данные. Действия здесь не меняют реальные серверы.');
  try {
    const data = await api('/api/snapshot');
    if (!Array.isArray(data.monitors)) throw Error('Неожиданный ответ');
    $('#logout').hidden = !data.settings?.auth_enabled;
    state = data; demo = false;
    banner(data.monitors.length ? null : 'Хостов пока нет. Нажмите «+ Хост» — для Windows и Linux лучше push-агент.');
    render();
  } catch (e) {
    if (e instanceof AuthError) return showLogin();
    if (!state) useDemo('Хаб недоступен — показаны демо-данные.');
    $('#engine').textContent = `Нет связи с хабом · ${clip(e.message, 40)}`;
  }
}
function useDemo(text) { state = demoData(); demo = true; banner(text); render(); }
function banner(text) { const b = $('#mode-banner'); b.hidden = !text; b.textContent = text ?? ''; }
function toast(text, bad = false) { const t = h('div', { class: `toast${bad ? ' bad' : ''}`, role: bad ? 'alert' : 'status' }, clip(text, 200)); $('#toasts').append(t); setTimeout(() => t.remove(), 5000); }
// Обёртка для действий: демо не трогает сервер, ошибки — в тост, 401 — в окно входа.
async function act(fn, okText) {
  if (demo) return toast('Это демо: действие не отправлено на сервер.');
  try { await fn(); if (okText) toast(okText); await load(); }
  catch (e) { if (e instanceof AuthError) showLogin(); else toast(e.message, true); }
}

// ── Рендер ───────────────────────────────────────────
function render() {
  const ms = state.monitors;
  const bad = ms.filter(m => BAD.has(m.status));
  const down = ms.filter(m => m.status === 'down').length;
  const ok = ms.filter(m => m.status === 'up').length;

  // Шкала «HP» парка: один сегмент на хост.
  $('#fleet-ok').textContent = `${ok}/${ms.length}`;
  $('#fleet-bar').replaceChildren(...ms.map(m => h('span', { class: `seg ${m.status}`, title: `${clip(m.name, 40)}: ${LABEL[m.status] ?? m.status}` })));
  $('#fleet-bar').setAttribute('aria-label', `В строю ${ok} из ${ms.length}`);

  // Уровень угрозы 1..5: простая формула от числа упавших/деградировавших.
  const threat = Math.min(5, 1 + down * 2 + (bad.length - down));
  $('#threat').dataset.level = String(threat);
  $('#threat-pips').replaceChildren(...[1, 2, 3, 4, 5].map(i => h('i', { class: i <= threat ? 'on' : '' })));
  $('#threat-text').textContent = ['', 'Спокойно', 'Наблюдение', 'Повышенный', 'Высокий', 'Критический'][threat];

  const visible = ms.filter(m => filter === 'all' || (filter === 'attention' ? BAD.has(m.status) || failed(m).length : osOf(m) === filter))
    .sort((a, b) => rank(a) - rank(b) || String(a.name).localeCompare(String(b.name)));
  $('#unit-grid').replaceChildren(...(visible.length ? visible.map(unit) : [h('p', { class: 'empty' }, ms.length ? 'Нет хостов под этот фильтр.' : 'Пока пусто.')]));
  $('#feed').replaceChildren(...feed());
  $('#security').replaceChildren(...security());
  $('#games').replaceChildren(...games());
  const e = state.engine;
  $('#engine').textContent = demo ? 'Демо-режим · данные не настоящие' : e?.last_tick ? `Движок проверок активен · тик ${fmtTime(e.last_tick)}` : 'Движок: нет данных';
}
const rank = m => ({ down: 0, pending: 1, degraded: 2, watching: 2, stale: 3 }[m.status] ?? (failed(m).length ? 2.5 : 5));
const failed = m => Array.isArray(m.result?.metrics?.failed_units) ? m.result.metrics.failed_units.slice(0, 6) : [];

// Карточка хоста — как карточка юнита в RTS: портрет (ОС), статус, ресурсы, службы.
function unit(m) {
  const mt = m.result?.metrics ?? {};
  const os = osOf(m);
  const subtitle = m.kind === 'push' ? [mt.hostname, mt.os].filter(Boolean).join(' · ') || m.target || 'push-агент' : m.target;
  const card = h('article', { class: `unit ${m.status}`, tabindex: '0', 'data-id': m.id, 'aria-label': `${clip(m.name, 60)}, ${LABEL[m.status] ?? ''}` },
    h('header', { class: 'unit-head' },
      h('span', { class: `os ${os}`, title: { windows: 'Windows', linux: 'Linux', net: 'Сетевая проверка' }[os] }, { windows: 'WIN', linux: 'LNX', net: 'NET' }[os]),
      h('div', { class: 'unit-id' }, h('strong', {}, clip(m.name, 40)), h('small', { title: clip(subtitle, 200) }, clip(subtitle, 52))),
      h('span', { class: `state ${m.status}` }, LABEL[m.status] ?? clip(m.status, 16))));

  const uptime = mt.uptime_seconds ?? mt.uptime_s;
  const third = m.kind === 'push'
    ? vital('Пакет', m.last_push ? `${ago((state.now ?? Date.now()) - m.last_push)} назад` : 'ещё нет')
    : vital('Отклик', m.result?.latency != null ? `${Math.round(m.result.latency)} мс` : '—');
  // Кольца CPU / RAM — только для агентских хостов.
  if (mt.cpu !== undefined || mt.ram !== undefined) {
    card.append(h('div', { class: 'gauges' },
      ring('CPU', pct(mt.cpu), m.cpu_warn), ring('RAM', pct(mt.ram), m.ram_warn),
      h('div', { class: 'vitals' }, third,
        vital('Аптайм 24ч', m.uptime != null ? `${Number(m.uptime).toFixed(2)}%` : '—'),
        vital('Загрузка', Number.isInteger(uptime) ? ago(uptime * 1000) : '—'))));
  } else {
    card.append(h('div', { class: 'vitals row' }, third,
      vital('Аптайм 24ч', m.uptime != null ? `${Number(m.uptime).toFixed(2)}%` : '—'),
      vital('Тип', String(m.kind).toUpperCase().slice(0, 6))));
  }

  // Диски: по томам, если агент их прислал, иначе один общий показатель.
  const disks = Array.isArray(mt.disks) ? mt.disks.slice(0, 4) : pct(mt.disk) !== null ? [{ mount: os === 'windows' ? 'C:' : '/', used: mt.disk }] : [];
  if (disks.length) card.append(h('div', { class: 'disks' }, disks.map(d => bar(clip(d.mount, 14), pct(d.used), m.disk_warn, d.total_gb))));

  // Службы: зелёный — работает, красный — остановлена. Поле status (push-агент) или state (старый формат).
  if (Array.isArray(mt.services) && mt.services.length) {
    card.append(h('ul', { class: 'services', 'aria-label': 'Службы' }, mt.services.slice(0, 8).map(sv => {
      const st = String(sv.status ?? sv.state ?? '').toLowerCase();
      return h('li', { class: RUNNING.has(st) ? 'run' : 'stop', title: clip(st, 20) }, clip(sv.name, 22));
    })));
  }
  const f = failed(m);
  if (f.length) card.append(h('div', { class: 'failed' }, h('b', {}, os === 'windows' ? 'Сбойные службы' : 'Упавшие юниты'), f.map(u => h('code', {}, clip(u, 40)))));
  const flags = [mt.pending_reboot && 'Ждёт перезагрузки', mt.event_errors > 0 && `Критичных событий: ${Math.round(mt.event_errors)}`].filter(Boolean);
  if (flags.length) card.append(h('div', { class: 'flags' }, flags.map(x => h('span', {}, x))));

  card.append(h('footer', { class: 'unit-foot' }, history(m.history), h('span', { class: 'detail' }, clip(m.result?.detail ?? '', 70)),
    h('div', { class: 'unit-actions' },
      m.kind !== 'push' ? h('button', { type: 'button', 'data-act': 'check' }, 'Проверить') : null,
      m.kind === 'push' ? h('button', { type: 'button', 'data-act': 'rotate' }, 'Сменить ключ') : null,
      h('button', { type: 'button', 'data-act': 'delete', class: 'danger' }, 'Удалить'))));
  return card;
}
function vital(k, v) { return h('div', { class: 'vital' }, h('span', {}, k), h('b', {}, v)); }
function ring(label, value, warn) {
  const r = 22, c = 2 * Math.PI * r, v = value ?? 0;
  const svg = s('svg', { viewBox: '0 0 56 56', class: `ring ${level(value, warn)}`, 'aria-hidden': 'true' });
  svg.append(s('circle', { cx: 28, cy: 28, r, class: 'track' }), s('circle', { cx: 28, cy: 28, r, class: 'fill', 'stroke-dasharray': `${(c * v / 100).toFixed(1)} ${c.toFixed(1)}`, transform: 'rotate(-90 28 28)' }));
  return h('div', { class: 'gauge', role: 'img', 'aria-label': `${label} ${value ?? '—'}%` }, svg, h('b', {}, value === null ? '—' : Math.round(value)), h('span', {}, label));
}
function bar(label, value, warn, totalGb) {
  const fill = h('i', { class: level(value, warn) });
  fill.style.setProperty('--v', `${value ?? 0}%`); // CSSOM разрешён CSP, в отличие от style="…"
  const size = typeof totalGb === 'number' && Number.isFinite(totalGb) ? ` из ${totalGb >= 1000 ? `${(totalGb / 1000).toFixed(1)} ТБ` : `${Math.round(totalGb)} ГБ`}` : '';
  return h('div', { class: 'disk', title: `${label}: ${value === null ? '—' : Math.round(value)}%${size}` }, h('span', {}, label), h('div', { class: 'track' }, fill), h('b', {}, value === null ? '—' : `${Math.round(value)}%`));
}
function history(list) {
  const items = Array.isArray(list) ? list.slice(-36) : [];
  return h('div', { class: 'spark', 'aria-hidden': 'true' }, items.map(x => h('i', { class: ['up', 'down', 'degraded'].includes(x?.status) ? x.status : 'none' })));
}

// Лента событий в стиле kill feed: самые свежие сверху, открытые можно принять.
function feed() {
  const now = state.now ?? Date.now();
  const list = (state.incidents ?? []).slice().sort((a, b) => b.started_at - a.started_at).slice(0, 12);
  if (!list.length) return [h('li', { class: 'empty' }, 'Тишина. Инцидентов нет.')];
  return list.map(i => {
    const open = !i.ended_at, kind = open ? (i.severity === 'down' ? 'crit' : 'warn') : 'ok';
    return h('li', { class: kind },
      h('time', {}, fmtTime(i.started_at)),
      h('div', {}, h('strong', {}, clip(i.name, 40)), ' ', h('span', { class: 'verb' }, open ? (i.severity === 'down' ? 'упал' : 'деградировал') : 'восстановлен'),
        h('p', {}, clip(i.detail, 90)),
        open ? (i.acknowledged ? h('span', { class: 'acked' }, 'принят') : h('button', { type: 'button', class: 'ack', 'data-ack': i.id }, 'Принять')) : null),
      h('span', { class: 'dur' }, open ? ago(now - i.started_at) : ago(i.ended_at - i.started_at)));
  });
}

// Будущие панели (план P1/P2). В реальном режиме — честная заглушка, без выдуманных цифр.
function security() {
  const sec = state.security;
  if (!sec) return [h('li', { class: 'muted' }, 'Появится вместе с security-модулем агента: неудачные входы SSH/RDP, новые порты, изменения sudoers, статус Defender/ufw.')];
  return sec.map(([k, v, lvl]) => h('li', { class: lvl }, h('span', {}, k), h('b', {}, v)));
}
function games() {
  const g = state.games;
  if (!g) return [h('li', { class: 'muted' }, 'Появится с gamedev-пробами: A2S/RCON, онлайн, tickrate, пинг по регионам.')];
  return g.map(x => h('li', { class: x.state },
    h('div', {}, h('strong', {}, clip(x.name, 30)), h('small', {}, clip(x.map, 30))),
    h('span', { class: 'players' }, `${x.players}/${x.max}`), h('span', { class: 'tick' }, `${x.tick} tick`)));
}

// ── Действия ─────────────────────────────────────────
function showLogin() { const d = $('#login'); if (!d.open) { $('#login-error').textContent = ''; d.showModal(); $('#login-key').focus(); } }
$('#login-form').addEventListener('submit', async e => {
  e.preventDefault();
  const key = $('#login-key').value;
  try { await api('/api/login', { method: 'POST', body: JSON.stringify({ key }) }); $('#login-key').value = ''; $('#login').close(); await load(); }
  catch (err) { $('#login-error').textContent = err.message; }
});
$('#login-demo').addEventListener('click', () => { $('#login').close(); useDemo('Демо-данные. Войдите, чтобы увидеть свои серверы.'); });
$('#logout').addEventListener('click', async () => { try { await api('/api/logout', { method: 'POST' }); } catch { /* всё равно показываем вход */ } showLogin(); });

let confirmAction = null;
function ask(text, fn) { confirmAction = fn; $('#confirm-text').textContent = text; $('#confirm').showModal(); }
$('#confirm-ok').addEventListener('click', async () => { $('#confirm').close(); const fn = confirmAction; confirmAction = null; if (fn) await fn(); });

$('#check-all').addEventListener('click', () => act(async () => { const r = await api('/api/check', { method: 'POST' }); toast(`Поставлено в очередь: ${Number(r.queued) || 0}`); }));
$('#unit-grid').addEventListener('click', e => {
  const b = e.target.closest('button[data-act]'); if (!b) return;
  const id = b.closest('.unit')?.dataset.id, m = state.monitors.find(x => x.id === id);
  if (!m || (!demo && !isId(id))) return;
  if (b.dataset.act === 'check') act(() => api(`/api/monitors/${id}/check`, { method: 'POST' }), `Проверка ${clip(m.name, 30)} запущена`);
  if (b.dataset.act === 'delete') ask(`Удалить «${clip(m.name, 60)}» вместе с историей проверок? Это не отменить.`, () => act(() => api(`/api/monitors/${id}`, { method: 'DELETE' }), 'Хост удалён'));
  if (b.dataset.act === 'rotate') ask(`Выпустить новый ключ для «${clip(m.name, 60)}»? Старый перестанет работать сразу — агент на хосте нужно будет переустановить.`,
    () => act(async () => { const r = await api(`/api/monitors/${id}/push-key`, { method: 'POST' }); showKey(id, r.push_key); }));
});
$('#feed').addEventListener('click', e => {
  const b = e.target.closest('button[data-ack]'); if (!b) return;
  const id = b.dataset.ack;
  if (demo) { const i = state.incidents.find(x => x.id === id); if (i) i.acknowledged = 1; render(); return toast('Инцидент принят (демо).'); }
  if (isId(id)) act(() => api(`/api/incidents/${id}/ack`, { method: 'POST' }), 'Инцидент принят. Проверки продолжаются.');
});

// Форма добавления: поля зависят от типа проверки.
function syncKind() {
  const kind = $('#add-form').elements.kind.value;
  const t = $('#add-form').elements.target;
  $('#f-port').hidden = kind !== 'tcp'; $('#f-token').hidden = kind !== 'agent';
  t.required = kind !== 'push';
  $('#target-label').textContent = { push: 'Описание (необязательно)', http: 'URL', tcp: 'IP или домен', agent: 'Адрес агента /health' }[kind];
  t.placeholder = { push: 'Windows 11 · билд-машина', http: 'https://example.com/health', tcp: 'db.example.com', agent: 'https://server.example.com/health' }[kind];
}
$('#add-form').addEventListener('change', e => { if (e.target.name === 'kind') syncKind(); });
$('#add-host').addEventListener('click', () => { if (demo) return toast('Это демо: войдите, чтобы добавлять хосты.'); $('#add-form').reset(); $('#add-error').textContent = ''; syncKind(); $('#add').showModal(); });
$('#add-form').addEventListener('submit', async e => {
  e.preventDefault();
  const f = new FormData(e.target), kind = f.get('kind');
  const payload = { name: f.get('name'), environment: f.get('environment'), kind, target: f.get('target'), interval_seconds: Number(f.get('interval_seconds')), failure_threshold: Number(f.get('failure_threshold')) };
  if (kind === 'tcp') payload.port = Number(f.get('port'));
  if (kind === 'agent') payload.agent_token = f.get('agent_token');
  try {
    const r = await api('/api/monitors', { method: 'POST', body: JSON.stringify(payload) });
    $('#add').close(); toast('Хост добавлен');
    if (kind === 'push' && r.push_key) showKey(r.id, r.push_key);
    await load();
  } catch (err) { if (err instanceof AuthError) { $('#add').close(); showLogin(); } else $('#add-error').textContent = err.message; }
});

// Ключ и команды установки: проверяем формат, вставляем только как текст.
function showKey(id, key) {
  if (!isId(id) || !/^[a-f\d]{64}$/.test(String(key))) return toast('Сервер вернул ключ в неожиданном формате.', true);
  const origin = /^https?:\/\/[^\s'"`;|&$\\]+$/.test(state?.settings?.origin ?? '') ? state.settings.origin : location.origin;
  $('#key-value').value = key;
  $('#key-linux').textContent = `curl -fsSL --proto '=https' ${origin}/install/linux.sh -o install.sh\nsudo bash install.sh --url ${origin} --id ${id}`;
  $('#key-windows').textContent = `iwr ${origin}/install/windows.ps1 -OutFile install.ps1\npowershell -ExecutionPolicy Bypass -File .\\install.ps1 -Url ${origin} -Id ${id}`;
  $('#key').showModal(); $('#key-value').select();
}
document.addEventListener('click', async e => {
  const close = e.target.closest('[data-close]'); if (close) $(`#${close.dataset.close}`)?.close();
  const copy = e.target.closest('[data-copy]');
  if (copy) { try { await navigator.clipboard.writeText($(`#${copy.dataset.copy}`).value); toast('Скопировано'); } catch { toast('Не удалось скопировать — выделите вручную.', true); } }
});
// Ключ не должен висеть в DOM после закрытия окна любым способом (Esc тоже).
$('#key').addEventListener('close', () => { $('#key-value').value = ''; });

// ── Командная палитра: «/» или Ctrl+K ───────────────
function openPalette() { const d = $('#palette'); if (!d.open) { d.showModal(); $('#palette-input').value = ''; paletteList(''); $('#palette-input').focus(); } }
function paletteList(q) {
  const ql = q.trim().toLowerCase();
  const hits = state.monitors.filter(m => !ql || [m.name, m.target, ...(m.result?.metrics?.services ?? []).map(x => x.name)].some(t => String(t ?? '').toLowerCase().includes(ql))).slice(0, 8);
  $('#palette-list').replaceChildren(...hits.map((m, i) => h('li', { role: 'option', tabindex: '-1', 'data-id': m.id, 'aria-selected': i === 0 ? 'true' : 'false' },
    h('span', { class: `dot ${m.status}` }), clip(m.name, 40), h('small', {}, clip(m.target, 40)))));
}
function jump(id) {
  $('#palette').close();
  const el = $$('.unit').find(u => u.dataset.id === id);
  if (el) { el.scrollIntoView({ block: 'center', behavior: 'smooth' }); el.focus({ preventScroll: true }); el.classList.add('ping'); setTimeout(() => el.classList.remove('ping'), 1200); }
}
document.addEventListener('keydown', e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) || $$('dialog').some(d => d.open);
  if (!state || typing) return;
  if (e.key === '/' || (e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey))) { e.preventDefault(); openPalette(); }
});
$('#open-palette').addEventListener('click', () => state && openPalette());
$('#palette-input').addEventListener('input', e => paletteList(e.target.value));
$('#palette-input').addEventListener('keydown', e => { if (e.key === 'Enter') { const first = $('#palette-list li'); if (first) jump(first.dataset.id); } });
$('#palette-list').addEventListener('click', e => { const li = e.target.closest('li'); if (li) jump(li.dataset.id); });
$('#palette').addEventListener('click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
document.querySelector('.filters').addEventListener('click', e => {
  const b = e.target.closest('button[data-filter]'); if (!b || !state) return;
  filter = b.dataset.filter;
  $$('.filters button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
  render();
});
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString('ru-RU'); }, 1000);
setInterval(() => { if (!demo && !document.hidden && !$('#login').open) load(); }, 5000);

// Демо-данные в формате push-агента (lib/ingest.mjs → sanitizeMetrics).
function demoData() {
  const now = Date.now();
  const hist = (badFrom, kind = 'down') => Array.from({ length: 36 }, (_, i) => ({ status: badFrom !== null && i >= badFrom ? kind : 'up' }));
  const mk = (name, kind, target, status, latency, detail, metrics, extra = {}) => ({ id: name, name, kind, target, status, enabled: true, result: { latency, detail, metrics }, uptime: 100, history: hist(null), cpu_warn: 90, ram_warn: 90, disk_warn: 90, last_push: kind === 'push' ? now - 12000 : null, ...extra });
  const svc = (...list) => list.map(([name, status]) => ({ name, status }));
  return {
    now,
    engine: { last_tick: now - 2000 },
    monitors: [
      mk('game-eu-01', 'push', '', 'down', 0, 'Агент не присылает данные 140 с', { cpu: 97, ram: 88, disk: 71, platform: 'linux', hostname: 'game-eu-01', os: 'Ubuntu 24.04.1 LTS', uptime_seconds: 86400 * 3, disks: [{ mount: '/', used: 71, total_gb: 160 }, { mount: '/srv/game', used: 64, total_gb: 480 }], services: svc(['ssh', 'active'], ['gameserver', 'failed'], ['ufw', 'active']), failed_units: ['gameserver.service'] }, { uptime: 98.61, history: hist(32), last_push: now - 140000 }),
      mk('win-build-01', 'push', '', 'degraded', 0, 'Диск: 94% · Службы не работают: Spooler · Ждёт перезагрузки', { cpu: 41, ram: 72, disk: 94, platform: 'win32', hostname: 'WIN-BUILD-01', os: 'Windows 11 Pro 24H2', uptime_seconds: 86400 * 12, disks: [{ mount: 'C:', used: 58, total_gb: 512 }, { mount: 'D:', used: 94, total_gb: 2000 }], services: svc(['W32Time', 'running'], ['TeamCity', 'running'], ['WinDefend', 'running'], ['Spooler', 'stopped']), failed_units: ['Spooler'], pending_reboot: true, event_errors: 2 }, { history: hist(30, 'degraded') }),
      mk('hub-01', 'push', '', 'up', 0, 'Агент на связи · OK', { cpu: 12, ram: 38, disk: 33, platform: 'linux', hostname: 'hub-01', os: 'Ubuntu 24.04.1 LTS', uptime_seconds: 86400 * 41, disks: [{ mount: '/', used: 33, total_gb: 80 }, { mount: '/var/lib', used: 47, total_gb: 200 }], services: svc(['stackwatch', 'active'], ['caddy', 'active'], ['ssh', 'active'], ['ufw', 'active']) }),
      mk('db-01', 'push', '', 'up', 0, 'Агент на связи · OK', { cpu: 64, ram: 81, disk: 41, platform: 'linux', hostname: 'db-01', os: 'Ubuntu 24.04.1 LTS', uptime_seconds: 86400 * 19, disks: [{ mount: '/', used: 41, total_gb: 80 }, { mount: '/var/lib/postgresql', used: 79, total_gb: 1000 }], services: svc(['postgresql', 'active'], ['pgbouncer', 'active'], ['ssh', 'active']) }),
      mk('win-desk-02', 'push', '', 'up', 0, 'Агент на связи · OK', { cpu: 23, ram: 61, disk: 66, platform: 'win32', hostname: 'DESK-02', os: 'Windows 11 Pro 24H2', uptime_seconds: 3600 * 7, disks: [{ mount: 'C:', used: 66, total_gb: 1000 }], services: svc(['WinDefend', 'running'], ['sshd', 'running'], ['wuauserv', 'running']) }),
      mk('api-public', 'http', 'https://api.example.net/health', 'up', 112, 'HTTP 200 · OK', null, { uptime: 99.97 }),
      mk('game-eu-01:27015', 'tcp', 'eu1.example.net', 'down', null, 'TCP 27015 закрыт', null, { uptime: 98.4, history: hist(33) })
    ],
    incidents: [
      { id: 'i1', name: 'game-eu-01', severity: 'down', started_at: now - 6 * 60000, ended_at: null, detail: 'gameserver.service: exit-code 137 (OOM killer)', acknowledged: 0 },
      { id: 'i2', name: 'game-eu-01:27015', severity: 'down', started_at: now - 5 * 60000, ended_at: null, detail: 'TCP 27015 закрыт', acknowledged: 0 },
      { id: 'i3', name: 'win-build-01', severity: 'degraded', started_at: now - 34 * 60000, ended_at: null, detail: 'Диск D: 94% · порог 90%', acknowledged: 1 },
      { id: 'i4', name: 'api-public', severity: 'down', started_at: now - 190 * 60000, ended_at: now - 186 * 60000, detail: 'HTTP 502, ожидается 200', acknowledged: 1 }
    ],
    security: [['Неудачные входы SSH, 1 ч', '214 · 3 IP', 'warn'], ['Неудачные входы RDP, 1 ч', '0', 'ok'], ['Новые порты на прослушке', 'нет', 'ok'], ['Изменения sudoers / Администраторов', 'нет', 'ok'], ['Defender / ufw', 'активны', 'ok'], ['TLS-сертификат hub-01', '61 дн.', 'ok']],
    games: [
      { name: 'EU-1 · Survival', map: 'нет ответа A2S', players: 0, max: 64, tick: 0, state: 'crit' },
      { name: 'EU-2 · Arena', map: 'de_harbor', players: 38, max: 40, tick: 64, state: 'ok' },
      { name: 'US-1 · Arena', map: 'de_canyon', players: 12, max: 40, tick: 61, state: 'warn' }
    ]
  };
}

load();
