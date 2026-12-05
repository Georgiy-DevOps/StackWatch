'use strict';
// StackWatch · Command Deck — экспериментальный интерфейс (только чтение).
// Безопасность: данные агентов считаются недоверенными. Весь вывод идёт через
// textContent / setAttribute, HTML-синки (inner/outer HTML) не используются — поэтому страница
// работает под CSP с require-trusted-types-for 'script' (любой HTML-sink
// упадёт с ошибкой вместо XSS). Числа зажимаются в диапазон перед попаданием в CSS.

const $ = s => document.querySelector(s);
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
const LABEL = { up: 'В строю', down: 'Недоступен', degraded: 'Внимание', pending: 'Проверяем', unknown: 'Ждём данные', paused: 'Пауза', stale: 'Нет данных', maintenance: 'Техработы', recovering: 'Восстановление' };
const BAD = new Set(['down', 'degraded', 'pending', 'stale']);

// ОС: из метрик агента (platform), иначе — эвристика по имени. Только whitelist значений.
function osOf(m) {
  const p = String(m.result?.metrics?.platform ?? m.os ?? '').toLowerCase();
  if (p === 'win32' || p === 'windows') return 'windows';
  if (p === 'linux') return 'linux';
  return /win/i.test(m.name) ? 'windows' : m.kind === 'agent' ? 'linux' : 'net';
}

let state = null, demo = false, filter = 'all', lastOk = 0;

async function load() {
  if (new URLSearchParams(location.search).has('demo')) return useDemo('Демо-данные: добавлены диски, службы, упавшие юниты и будущие панели.');
  try {
    const r = await fetch('/api/snapshot', { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000), credentials: 'same-origin' });
    if (r.status === 401) return useDemo('Нужен вход: войдите в классическом интерфейсе, затем вернитесь. Пока показаны демо-данные.');
    if (!r.ok) throw Error(`HTTP ${r.status}`);
    const data = await r.json();
    if (!Array.isArray(data.monitors) || !data.monitors.length) return useDemo('Серверов пока нет — показаны демо-данные.');
    state = data; demo = false; lastOk = Date.now(); banner(null); render();
  } catch (e) {
    if (!state) useDemo('Хаб недоступен — показаны демо-данные.');
    $('#engine').textContent = `Нет связи с хабом · ${clip(e.message, 40)}`;
  }
}
function useDemo(text) { state = demoData(); demo = true; banner(text); render(); }
function banner(text) { const b = $('#mode-banner'); b.hidden = !text; b.textContent = text ?? ''; }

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
    .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  $('#unit-grid').replaceChildren(...(visible.length ? visible.map(unit) : [h('p', { class: 'empty' }, 'Нет хостов под этот фильтр.')]));
  $('#feed').replaceChildren(...feed());
  $('#security').replaceChildren(...security());
  $('#games').replaceChildren(...games());
  const e = state.engine;
  $('#engine').textContent = demo ? 'Демо-режим · данные не настоящие' : e?.last_tick ? `Движок проверок активен · тик ${fmtTime(e.last_tick)}` : 'Движок: нет данных';
}
const rank = m => ({ down: 0, pending: 1, degraded: 2, stale: 3 }[m.status] ?? (failed(m).length ? 2.5 : 5));
const failed = m => Array.isArray(m.result?.metrics?.failed_units) ? m.result.metrics.failed_units.slice(0, 6) : [];

// Карточка хоста — как карточка юнита в RTS: портрет (ОС), статус, ресурсы, службы.
function unit(m) {
  const mt = m.result?.metrics ?? {};
  const os = osOf(m);
  const card = h('article', { class: `unit ${m.status}`, tabindex: '0', 'aria-label': `${clip(m.name, 60)}, ${LABEL[m.status] ?? ''}` },
    h('header', { class: 'unit-head' },
      h('span', { class: `os ${os}`, title: { windows: 'Windows', linux: 'Linux', net: 'Сетевая проверка' }[os] }, { windows: 'WIN', linux: 'LNX', net: 'NET' }[os]),
      h('div', { class: 'unit-id' }, h('strong', {}, clip(m.name, 40)), h('small', {}, clip(m.target, 52))),
      h('span', { class: `state ${m.status}` }, LABEL[m.status] ?? clip(m.status, 16))));

  // Кольца CPU / RAM — только для агентских хостов.
  if (mt.cpu !== undefined || mt.ram !== undefined) {
    card.append(h('div', { class: 'gauges' },
      ring('CPU', pct(mt.cpu), m.cpu_warn), ring('RAM', pct(mt.ram), m.ram_warn),
      h('div', { class: 'vitals' },
        vital('Отклик', m.result?.latency != null ? `${Math.round(m.result.latency)} мс` : '—'),
        vital('Аптайм 24ч', m.uptime != null ? `${Number(m.uptime).toFixed(2)}%` : '—'),
        vital('Загрузка', mt.uptime_s ? ago(mt.uptime_s * 1000) : '—'))));
  } else {
    card.append(h('div', { class: 'vitals row' },
      vital('Отклик', m.result?.latency != null ? `${Math.round(m.result.latency)} мс` : '—'),
      vital('Аптайм 24ч', m.uptime != null ? `${Number(m.uptime).toFixed(2)}%` : '—'),
      vital('Тип', String(m.kind).toUpperCase().slice(0, 6))));
  }

  // Диски: по томам, если агент их прислал, иначе один общий показатель.
  const disks = Array.isArray(mt.disks) ? mt.disks.slice(0, 4) : pct(mt.disk) !== null ? [{ mount: os === 'windows' ? 'C:' : '/', used: mt.disk }] : [];
  if (disks.length) card.append(h('div', { class: 'disks' }, disks.map(d => bar(clip(d.mount, 14), pct(d.used), m.disk_warn))));

  // Службы: зелёный — работает, красный — остановлена. Упавшие systemd-юниты — отдельной плашкой.
  if (Array.isArray(mt.services) && mt.services.length) {
    card.append(h('ul', { class: 'services', 'aria-label': 'Службы' }, mt.services.slice(0, 8).map(sv =>
      h('li', { class: sv.state === 'running' || sv.state === 'active' ? 'run' : 'stop', title: clip(sv.state, 20) }, clip(sv.name, 22)))));
  }
  const f = failed(m);
  if (f.length) card.append(h('div', { class: 'failed' }, h('b', {}, os === 'windows' ? 'Остановлены службы' : 'Упавшие юниты'), f.map(u => h('code', {}, clip(u, 40)))));

  card.append(h('footer', { class: 'unit-foot' }, history(m.history), h('span', { class: 'detail' }, clip(m.result?.detail ?? '', 70))));
  return card;
}
function vital(k, v) { return h('div', { class: 'vital' }, h('span', {}, k), h('b', {}, v)); }
function ring(label, value, warn) {
  const r = 22, c = 2 * Math.PI * r, v = value ?? 0;
  const svg = s('svg', { viewBox: '0 0 56 56', class: `ring ${level(value, warn)}`, 'aria-hidden': 'true' });
  svg.append(s('circle', { cx: 28, cy: 28, r, class: 'track' }), s('circle', { cx: 28, cy: 28, r, class: 'fill', 'stroke-dasharray': `${(c * v / 100).toFixed(1)} ${c.toFixed(1)}`, transform: 'rotate(-90 28 28)' }));
  return h('div', { class: 'gauge', role: 'img', 'aria-label': `${label} ${value ?? '—'}%` }, svg, h('b', {}, value === null ? '—' : Math.round(value)), h('span', {}, label));
}
function bar(label, value, warn) {
  const fill = h('i', { class: level(value, warn) });
  fill.style.setProperty('--v', `${value ?? 0}%`); // CSSOM разрешён CSP, в отличие от style="…"
  return h('div', { class: 'disk' }, h('span', {}, label), h('div', { class: 'track' }, fill), h('b', {}, value === null ? '—' : `${Math.round(value)}%`));
}
function history(list) {
  const items = Array.isArray(list) ? list.slice(-36) : [];
  return h('div', { class: 'spark', 'aria-hidden': 'true' }, items.map(x => h('i', { class: ['up', 'down', 'degraded'].includes(x?.status) ? x.status : 'none' })));
}

// Лента событий в стиле kill feed: самые свежие сверху.
function feed() {
  const now = state.now ?? Date.now();
  const list = (state.incidents ?? []).slice().sort((a, b) => b.started_at - a.started_at).slice(0, 12);
  if (!list.length) return [h('li', { class: 'empty' }, 'Тишина. Инцидентов нет.')];
  return list.map(i => {
    const open = !i.ended_at, kind = open ? (i.severity === 'down' ? 'crit' : 'warn') : 'ok';
    return h('li', { class: kind },
      h('time', {}, fmtTime(i.started_at)),
      h('div', {}, h('strong', {}, clip(i.name, 40)), ' ', h('span', { class: 'verb' }, open ? (i.severity === 'down' ? 'упал' : 'деградировал') : 'восстановлен'),
        h('p', {}, clip(i.detail, 90))),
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

// Командная палитра: «/» или Ctrl+K.
function openPalette() { const d = $('#palette'); if (!d.open) { d.showModal(); $('#palette-input').value = ''; paletteList(''); $('#palette-input').focus(); } }
function paletteList(q) {
  const ql = q.trim().toLowerCase();
  const hits = state.monitors.filter(m => !ql || [m.name, m.target, ...(m.result?.metrics?.services ?? []).map(x => x.name)].some(t => String(t ?? '').toLowerCase().includes(ql))).slice(0, 8);
  $('#palette-list').replaceChildren(...hits.map((m, i) => h('li', { role: 'option', tabindex: '-1', 'data-name': m.name, 'aria-selected': i === 0 ? 'true' : 'false' },
    h('span', { class: `dot ${m.status}` }), clip(m.name, 40), h('small', {}, clip(m.target, 40)))));
}
function jump(name) {
  $('#palette').close();
  const el = [...document.querySelectorAll('.unit')].find(u => u.querySelector('strong')?.textContent === clip(name, 40));
  if (el) { el.scrollIntoView({ block: 'center', behavior: 'smooth' }); el.focus({ preventScroll: true }); el.classList.add('ping'); setTimeout(() => el.classList.remove('ping'), 1200); }
}

document.addEventListener('keydown', e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
  if ((e.key === '/' && !typing) || (e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey))) { e.preventDefault(); openPalette(); }
});
$('#open-palette').addEventListener('click', openPalette);
$('#palette-input').addEventListener('input', e => paletteList(e.target.value));
$('#palette-input').addEventListener('keydown', e => { if (e.key === 'Enter') { const first = $('#palette-list li'); if (first) jump(first.dataset.name); } });
$('#palette-list').addEventListener('click', e => { const li = e.target.closest('li'); if (li) jump(li.dataset.name); });
$('#palette').addEventListener('click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
document.querySelector('.filters').addEventListener('click', e => {
  const b = e.target.closest('button[data-filter]'); if (!b) return;
  filter = b.dataset.filter;
  document.querySelectorAll('.filters button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
  render();
});
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString('ru-RU'); }, 1000);
setInterval(() => { if (!demo && !document.hidden) load(); }, 5000);

// Демо-данные: расширенная модель метрик, которую планируется получать от push-агента.
function demoData() {
  const now = Date.now();
  const hist = (badFrom, kind = 'down') => Array.from({ length: 36 }, (_, i) => ({ status: badFrom !== null && i >= badFrom ? kind : 'up' }));
  const mk = (name, kind, target, status, latency, detail, metrics, extra = {}) => ({ id: name, name, kind, target, status, enabled: true, result: { latency, detail, metrics }, uptime: 100, history: hist(null), cpu_warn: 90, ram_warn: 90, disk_warn: 90, ...extra });
  return {
    now,
    engine: { last_tick: now - 2000 },
    monitors: [
      mk('game-eu-01', 'agent', 'https://eu1.example.net/agent', 'down', null, 'Нет ответа за 5 с · 2 ошибки подряд', { cpu: 97, ram: 88, platform: 'linux', uptime_s: 86400 * 3, disks: [{ mount: '/', used: 71 }, { mount: '/srv/game', used: 64 }], services: [{ name: 'sshd', state: 'active' }, { name: 'gameserver', state: 'failed' }, { name: 'node-exporter', state: 'active' }], failed_units: ['gameserver.service'] }, { uptime: 98.61, history: hist(32) }),
      mk('win-build-01', 'agent', 'https://build.example.net/agent', 'degraded', 64, 'Диск D: 94% · порог 90%', { cpu: 41, ram: 72, platform: 'win32', uptime_s: 86400 * 12, disks: [{ mount: 'C:', used: 58 }, { mount: 'D:', used: 94 }], services: [{ name: 'W32Time', state: 'running' }, { name: 'TeamCity', state: 'running' }, { name: 'WinDefend', state: 'running' }, { name: 'Spooler', state: 'stopped' }], failed_units: ['Spooler'] }, { uptime: 100, history: hist(30, 'degraded') }),
      mk('hub-01', 'agent', 'https://hub.example.net/agent', 'up', 18, 'HTTP 200 · OK', { cpu: 12, ram: 38, platform: 'linux', uptime_s: 86400 * 41, disks: [{ mount: '/', used: 33 }, { mount: '/var/lib', used: 47 }], services: [{ name: 'stackwatch', state: 'active' }, { name: 'caddy', state: 'active' }, { name: 'sshd', state: 'active' }, { name: 'ufw', state: 'active' }] }),
      mk('db-01', 'agent', 'https://db.example.net/agent', 'up', 9, 'HTTP 200 · OK', { cpu: 64, ram: 81, platform: 'linux', uptime_s: 86400 * 19, disks: [{ mount: '/', used: 41 }, { mount: '/var/lib/postgresql', used: 79 }], services: [{ name: 'postgresql', state: 'active' }, { name: 'pgbouncer', state: 'active' }, { name: 'sshd', state: 'active' }] }),
      mk('win-desk-02', 'agent', 'https://desk.example.net/agent', 'up', 52, 'HTTP 200 · OK', { cpu: 23, ram: 61, platform: 'win32', uptime_s: 3600 * 7, disks: [{ mount: 'C:', used: 66 }], services: [{ name: 'WinDefend', state: 'running' }, { name: 'sshd', state: 'running' }, { name: 'wuauserv', state: 'running' }] }),
      mk('api-public', 'http', 'https://api.example.net/health', 'up', 112, 'HTTP 200 · OK', null, { uptime: 99.97 }),
      mk('game-eu-01:27015', 'tcp', 'eu1.example.net:27015', 'down', null, 'TCP 27015 закрыт', null, { uptime: 98.4, history: hist(33) })
    ],
    incidents: [
      { id: 'i1', name: 'game-eu-01', severity: 'down', started_at: now - 6 * 60000, ended_at: null, detail: 'gameserver.service: exit-code 137 (OOM killer)' },
      { id: 'i2', name: 'game-eu-01:27015', severity: 'down', started_at: now - 5 * 60000, ended_at: null, detail: 'TCP 27015 закрыт' },
      { id: 'i3', name: 'win-build-01', severity: 'degraded', started_at: now - 34 * 60000, ended_at: null, detail: 'Диск D: 94% · порог 90%' },
      { id: 'i4', name: 'api-public', severity: 'down', started_at: now - 190 * 60000, ended_at: now - 186 * 60000, detail: 'HTTP 502, ожидается 200' }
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
