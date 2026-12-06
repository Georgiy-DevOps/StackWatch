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
const ENVS = ['prod', 'staging', 'dev'];
const GROUPS = ['all', 'attention', 'prod', 'staging', 'dev', 'linux', 'windows']; // клавиши 1–7

// ОС: из метрик агента (platform), иначе — эвристика по имени. Только whitelist значений.
function osOf(m) {
  const p = String(m.result?.metrics?.platform ?? '').toLowerCase();
  if (p === 'win32') return 'windows';
  if (p === 'linux') return 'linux';
  if (m.kind === 'game') return 'game';
  return /win/i.test(m.name) ? 'windows' : ['agent', 'push'].includes(m.kind) ? 'linux' : 'net';
}

let state = null, demo = false, filter = 'all', selected = null, role = 'admin';
const RANK = { viewer: 1, operator: 2, admin: 3 };
// Интерфейс прячет то, что роль всё равно не сможет сделать. Защита — на сервере (403), это только UX.
const allowed = need => (RANK[role] ?? 0) >= (RANK[need] ?? 3);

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
    if (!state || demo) await loadRole();
    alarmOnNew(data.incidents ?? []);
    state = data; demo = false;
    banner(data.monitors.length ? null : 'Хостов пока нет. Нажмите «+ Хост» — для Windows и Linux лучше push-агент.');
    render();
  } catch (e) {
    if (e instanceof AuthError) return showLogin();
    if (!state) useDemo('Хаб недоступен — показаны демо-данные.');
    $('#engine').textContent = `Нет связи с хабом · ${clip(e.message, 40)}`;
  }
}
async function loadRole() {
  try { const me = await api('/api/me'); role = ['viewer', 'operator', 'admin'].includes(me.role) ? me.role : 'viewer'; } catch { role = 'viewer'; }
  $$('[data-role]').forEach(el => { el.hidden = !allowed(el.dataset.role); });
  const b = $('#role-badge'); b.hidden = role === 'admin'; b.textContent = role;
}
function useDemo(text) { state = demoData(); demo = true; banner(text); render(); }
function banner(text) { const b = $('#mode-banner'); b.hidden = !text; b.textContent = text ?? ''; }
function toast(text, bad = false) { const t = h('div', { class: `toast${bad ? ' bad' : ''}`, role: bad ? 'alert' : 'status' }, clip(text, 200)); $('#toasts').append(t); setTimeout(() => t.remove(), 5000); }
// Обёртка для действий: демо не трогает сервер, ошибки — в тост, 401 — в окно входа.
async function act(fn, okText) {
  if (demo) return toast('Это демо: действие не отправлено на сервер.');
  try { await fn(); if (okText) toast(okText); await load(); if ($('#detail').open && detailId) openDetail(detailId); }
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

  const hadFocus = $('#unit-grid').contains(document.activeElement);
  const visible = ms.filter(m => filter === 'all' || (filter === 'attention' ? BAD.has(m.status) || failed(m).length : ENVS.includes(filter) ? m.environment === filter : osOf(m) === filter))
    .sort((a, b) => rank(a) - rank(b) || String(a.name).localeCompare(String(b.name)));
  $('#unit-grid').replaceChildren(...(visible.length ? visible.map(unit) : [h('p', { class: 'empty' }, ms.length ? 'Нет хостов под этот фильтр.' : 'Пока пусто.')]));
  if (hadFocus && selected) $$('.unit').find(u => u.dataset.id === selected)?.focus({ preventScroll: true });
  $('#feed').replaceChildren(...feed());
  $('#security').replaceChildren(...security());
  $('#minimap').replaceChildren(...minimap());
  $('#timeline').replaceChildren(...timeline());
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
  const card = h('article', { class: `unit ${m.status}${m.id === selected ? ' selected' : ''}${m.enabled === false ? ' off' : ''}`, tabindex: '0', 'data-id': m.id, 'aria-label': `${clip(m.name, 60)}, ${LABEL[m.status] ?? ''}` },
    h('header', { class: 'unit-head' },
      h('span', { class: `os ${os}`, title: { windows: 'Windows', linux: 'Linux', net: 'Сетевая проверка', game: 'Игровой сервер (A2S)' }[os] }, { windows: 'WIN', linux: 'LNX', net: 'NET', game: 'GAME' }[os]),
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
  } else if (m.kind === 'game') {
    const g = mt.game ?? {};
    card.append(h('div', { class: 'vitals row' }, vital('Онлайн', Number.isInteger(g.players) ? `${g.players}/${g.max_players}` : '—'), vital('Пинг', m.result?.latency != null && m.status !== 'down' ? `${Math.round(m.result.latency)} мс` : '—'), vital('Карта', clip(g.map || '—', 14))));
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
  const sc = mt.security ?? {};
  const flags = [mt.pending_reboot && 'Ждёт перезагрузки', mt.event_errors > 0 && `Критичных событий: ${Math.round(mt.event_errors)}`,
    (sc.new_ports ?? []).length && `Новые порты: ${sc.new_ports.slice(0, 4).join(', ')}`, (sc.new_admins ?? []).length && 'Новый администратор',
    sc.firewall === 'inactive' && 'Файрвол выкл', sc.defender === 'off' && 'Defender выкл', sc.auth_failed >= 20 && `Неудачных входов: ${Math.round(sc.auth_failed)}`].filter(Boolean);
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
  // Корреляция: связанные (parent_id) не засоряют ленту — у корня счётчик «+N связанных»
  const all = state.incidents ?? [];
  const kids = new Map();
  for (const i of all) if (i.parent_id && !i.ended_at) kids.set(i.parent_id, (kids.get(i.parent_id) ?? 0) + 1);
  const list = all.filter(i => !(i.parent_id && !i.ended_at)).sort((a, b) => b.started_at - a.started_at).slice(0, 12);
  if (!list.length) return [h('li', { class: 'empty' }, 'Тишина. Инцидентов нет.')];
  return list.map(i => {
    const open = !i.ended_at, kind = open ? (i.severity === 'down' ? 'crit' : 'warn') : 'ok';
    return h('li', { class: kind },
      h('time', {}, fmtTime(i.started_at)),
      h('div', {}, h('strong', {}, clip(i.name, 40)), ' ', h('span', { class: 'verb' }, open ? (i.severity === 'down' ? 'упал' : 'деградировал') : i.closure === 'removed' ? 'удалён' : ['changed', 'paused', 'maintenance'].includes(i.closure) ? 'закрыт' : 'восстановлен'),
        kids.get(i.id) ? h('span', { class: 'verb', title: all.filter(c => c.parent_id === i.id && !c.ended_at).map(c => clip(c.name, 40)).join(', ') }, ` · +${kids.get(i.id)} связанных`) : null,
        h('p', {}, clip(i.detail, 90)),
        open ? (i.acknowledged ? h('span', { class: 'acked' }, 'принят') : h('button', { type: 'button', class: 'ack', 'data-ack': i.id }, 'Принять')) : null),
      h('span', { class: 'dur' }, open ? ago(now - i.started_at) : ago(i.ended_at - i.started_at)));
  });
}

// Будущие панели (план P1/P2). В реальном режиме — честная заглушка, без выдуманных цифр.
// FIM: сколько файлов изменилось относительно эталона (данные с сервера, только числа и пути как текст)
function fimChanges(m) {
  const f = m.result?.metrics?.fim; if (!f) return 0;
  return ['changed', 'added', 'removed'].reduce((a, k) => a + (Array.isArray(f[k]) ? f[k].length : 0), 0);
}
// Окно хоста: целостность файлов и CVE пакетов. Ссылки на OSV строятся только из id по шаблону.
function renderHids(detail, mm) {
  const f = mm.result?.metrics?.fim, c = detail.cve, upd = mm.result?.metrics?.security_updates;
  const box = $('#detail-hids'); box.hidden = !f && !(c && (c.packages || c.enabled)) && upd === undefined;
  if (box.hidden) return;
  const li = (k, v, cls = '') => h('li', { class: cls }, h('span', {}, k), h('b', {}, v));
  const rows = [];
  if (f) {
    rows.push(li('Файлов под контролем', `${Number(f.files) || 0}${f.source === 'helper' ? ' · помощник' : ''}`));
    for (const [k, label] of [['changed', 'Изменён'], ['added', 'Новый'], ['removed', 'Удалён']]) for (const p of (Array.isArray(f[k]) ? f[k] : []).slice(0, 10)) rows.push(li(label, clip(p, 80), 'crit'));
    if (Array.isArray(f.gaps) && f.gaps.length) rows.push(li('Нет доступа', `${f.gaps.slice(0, 3).map(g => clip(g, 40)).join(', ')}${f.gaps.length > 3 ? '…' : ''} · установите stackwatch-fim`, 'warn'));
  }
  if (Number.isInteger(upd)) rows.push(li('Security-обновлений ждут', String(upd), upd ? 'warn' : 'ok'));
  if (c) {
    if (!c.enabled) rows.push(li('CVE', c.packages ? `${c.packages} пакетов получено · сверка выключена (CVE_SOURCE=osv)` : 'сверка выключена (CVE_SOURCE=osv)'));
    else if (!c.scanned_at) rows.push(li('CVE', c.packages ? `${c.packages} пакетов · сверка в очереди` : 'ждём список пакетов от агента 2.3+'));
    else {
      rows.push(li('CVE', `${Number(c.total) || 0} в ${(c.vulnerable ?? []).length} пакетах · ${clip(c.ecosystem, 24)} · ${ago(Date.now() - c.scanned_at)} назад${c.error ? ` · ошибка: ${clip(c.error, 60)}` : ''}`, c.total ? 'warn' : 'ok'));
      for (const v of (c.vulnerable ?? []).slice(0, 8)) {
        const ids = (Array.isArray(v.ids) ? v.ids : []).filter(id => /^[A-Z][A-Z\d]{1,15}-[\w.:-]{1,64}$/.test(id)).slice(0, 3);
        rows.push(h('li', {}, h('span', {}, `${clip(v.name, 40)} ${clip(v.version, 30)}`), h('b', {}, ...ids.flatMap((id, i) => [i ? ', ' : '', h('a', { href: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`, target: '_blank', rel: 'noopener noreferrer' }, id)]), Number(v.count) > ids.length ? ` +${Number(v.count) - ids.length}` : '')));
      }
    }
  }
  $('#detail-hids-list').replaceChildren(...rows);
}
// Панель безопасности: сводка по security-телеметрии push-агентов (HIDS-lite).
function security() {
  const hosts = state.monitors.filter(m => m.result?.metrics?.security);
  if (!hosts.length) return [h('li', { class: 'muted' }, 'Нет данных: обновите push-агент до 2.2+ (Linux: журнал SSH, порты, sudo, ufw; Windows: вход/RDP, порты, Администраторы, Defender, файрвол).')];
  const sum = k => hosts.reduce((a, m) => a + (Number(m.result.metrics.security[k]) || 0), 0);
  const ips = [...new Set(hosts.flatMap(m => m.result.metrics.security.failed_ips ?? []))];
  const items = [];
  const row = (k, v, lvl, extra) => h('li', { class: lvl }, h('span', {}, k), h('b', {}, v), extra ?? null);
  const fails = sum('auth_failed'), rdp = sum('rdp_failed');
  items.push(row('Неудачные входы за интервал', `${fails}${ips.length ? ` · ${ips.length} IP` : ''}`, fails >= 20 ? 'warn' : 'ok'));
  if (ips.length) items.push(h('li', { class: 'ips' }, ips.slice(0, 6).map(ip => h('code', { title: 'Источник неудачных входов' }, clip(ip, 45)))));
  if (hosts.some(m => m.result.metrics.platform === 'win32')) items.push(row('Из них RDP', String(rdp), rdp ? 'warn' : 'ok'));
  // По хостам: новые порты / админы относительно эталона — с кнопкой «Принять как норму»
  for (const m of hosts) {
    const sec = m.result.metrics.security, np = sec.new_ports ?? [], na = sec.new_admins ?? [], fc = fimChanges(m);
    if (!np.length && !na.length && !fc) continue;
    const accept = h('button', { type: 'button', class: 'ack', 'data-accept': m.id, title: 'Сделать текущие порты, администраторов и отпечатки файлов эталоном' }, 'Принять как норму');
    items.push(h('li', { class: 'crit host-sec' }, h('span', {}, clip(m.name, 30)), h('b', {}, [np.length ? `порты ${np.slice(0, 6).join(', ')}` : '', na.length ? `админы ${na.slice(0, 3).map(a => clip(a, 24)).join(', ')}` : '', fc ? `файлы ${fc}` : ''].filter(Boolean).join(' · ')), accept));
  }
  if (!hosts.some(m => (m.result.metrics.security.new_ports ?? []).length || (m.result.metrics.security.new_admins ?? []).length || fimChanges(m))) items.push(row('Новые порты, админы, изменения файлов', 'нет', 'ok'));
  const upd = hosts.filter(m => Number(m.result.metrics.security_updates) > 0);
  if (upd.length) items.push(row('Security-обновления ждут', upd.slice(0, 4).map(m => `${clip(m.name, 16)}: ${Number(m.result.metrics.security_updates)}`).join(', '), 'warn'));
  const off = (k, bad) => hosts.filter(m => m.result.metrics.security[k] === bad).map(m => clip(m.name, 20));
  const fwOff = off('firewall', 'inactive'), defOff = off('defender', 'off');
  items.push(row('Файрвол', fwOff.length ? `выкл: ${fwOff.join(', ')}` : 'включён везде', fwOff.length ? 'crit' : 'ok'));
  if (hosts.some(m => m.result.metrics.platform === 'win32')) items.push(row('Defender', defOff.length ? `выкл: ${defOff.join(', ')}` : 'включён', defOff.length ? 'crit' : 'ok'));
  const certs = state.monitors.filter(m => typeof m.result?.tls_days === 'number').sort((a, b) => a.result.tls_days - b.result.tls_days)[0];
  if (certs) items.push(row(`TLS ${clip(certs.name, 20)}`, `${certs.result.tls_days} дн.`, certs.result.tls_days < 14 ? 'crit' : certs.result.tls_days < 30 ? 'warn' : 'ok'));
  return items;
}

// Мини-карта: колонки по окружениям, клетка = хост. Как миникарта в RTS: где «горит фронт».
function minimap() {
  const cols = ENVS.map(env => [env, state.monitors.filter(m => (m.environment ?? 'prod') === env)]).filter(([, list]) => list.length);
  if (!cols.length) return [h('p', { class: 'muted' }, 'Пока пусто.')];
  return cols.map(([env, list]) => h('div', { class: 'map-col' }, h('span', { class: 'map-env' }, env.toUpperCase()),
    h('div', { class: 'map-cells' }, list.slice().sort((a, b) => rank(a) - rank(b)).map(m =>
      h('button', { type: 'button', class: `cell ${m.status}${m.id === selected ? ' selected' : ''}`, 'data-map': m.id, title: `${clip(m.name, 40)} · ${LABEL[m.status] ?? m.status}`, 'aria-label': `${clip(m.name, 40)}, ${LABEL[m.status] ?? ''}` }, { windows: 'W', linux: 'L', net: 'N', game: 'G' }[osOf(m)])))));
}

// Таймлайн инцидентов за 24 ч: полоса на хост, отрезки = инциденты. «Реплей боя»: что упало первым.
function timeline() {
  const now = state.now ?? Date.now(), from = now - 86400000;
  // Строка таймлайна — по id проверки, а не по имени: новый хост с тем же именем не наследует
  // историю удалённого. Инциденты удалённых хостов (closure=removed, нет в monitors) не рисуем.
  const live = new Map(state.monitors.map(m => [m.id, m]));
  const list = (state.incidents ?? []).filter(i => (i.ended_at ?? now) >= from && i.closure !== 'removed' && (demo || live.has(i.monitor_id)));
  if (!list.length) return [h('p', { class: 'muted' }, 'За сутки инцидентов не было.')];
  const byHost = new Map();
  for (const i of list) { const k = String(demo ? i.name : i.monitor_id); if (!byHost.has(k)) byHost.set(k, []); byHost.get(k).push(i); }
  const rows = [...byHost].sort((a, b) => Math.min(...a[1].map(i => i.started_at)) - Math.min(...b[1].map(i => i.started_at))).slice(0, 12);
  const pos = ts => Math.max(0, Math.min(100, (ts - from) / 864000)); // % от суток
  const axis = h('div', { class: 'tl-axis' }, [0, 4, 8, 12, 16, 20, 24].map(hh => { const t = h('span', {}, hh === 24 ? 'сейчас' : fmtTime(from + hh * 3600000)); t.style.setProperty('--x', `${hh / 24 * 100}%`); return t; }));
  return [...rows.map(([key, incs]) => { const name = live.get(key)?.name ?? incs[0].name; return h('div', { class: 'tl-row' }, h('span', { class: 'tl-name', title: clip(name, 80) }, clip(name, 22)),
    h('div', { class: 'tl-track' }, incs.map(i => {
      const a = pos(Math.max(i.started_at, from)), b = pos(i.ended_at ?? now);
      const seg = h('i', { class: `${i.severity === 'down' ? 'crit' : 'warn'}${i.ended_at ? '' : ' open'}`, title: `${fmtTime(i.started_at)}–${i.ended_at ? fmtTime(i.ended_at) : 'сейчас'} · ${clip(i.detail, 80)}` });
      seg.style.setProperty('--a', `${a}%`); seg.style.setProperty('--w', `${Math.max(0.6, b - a)}%`);
      return seg;
    }))); }), axis];
}

// Игровые серверы: проверки типа game (A2S_INFO). Онлайн, карта, пинг; клик — окно хоста.
function games() {
  const list = state.monitors.filter(m => m.kind === 'game');
  if (!list.length) return [h('li', { class: 'muted' }, 'Добавьте игровой сервер: «+ Хост» → «Игровой (A2S)». Работает с Source/Steam-серверами (CS2, Rust, ARK, Valheim и др.) по query-порту.')];
  return list.slice().sort((a, b) => rank(a) - rank(b)).map(m => {
    const g = m.result?.metrics?.game ?? {}, st = m.status === 'down' ? 'crit' : BAD.has(m.status) ? 'warn' : 'ok';
    const fill = h('i'); fill.style.setProperty('--v', `${g.max_players > 0 ? Math.min(100, 100 * g.players / g.max_players) : 0}%`);
    return h('li', { class: st, 'data-game': m.id, tabindex: '0' },
      h('div', {}, h('strong', {}, clip(m.name, 30)), h('small', {}, m.status === 'down' ? clip(m.result?.detail ?? 'нет ответа', 40) : [clip(g.map, 24), g.game ? clip(g.game, 24) : ''].filter(Boolean).join(' · '))),
      h('span', { class: 'players' }, Number.isInteger(g.players) ? `${g.players}/${g.max_players}${g.bots ? ` +${g.bots}б` : ''}` : '—', h('span', { class: 'slots' }, fill)),
      h('span', { class: 'tick', title: [typeof g.tickrate === 'number' ? `Тикрейт ${g.tickrate}` : '', g.join ? (g.join.ok ? 'Вход возможен' : 'Вход невозможен') : ''].filter(Boolean).join(' · ') || null },
        m.result?.latency != null && m.status !== 'down' ? `${Math.round(m.result.latency)} мс` : '—',
        typeof g.tickrate === 'number' ? h('small', { class: 'tickrate' }, `${Number(g.tickrate)} tick`) : null,
        g.join ? h('small', { class: g.join.ok ? 'join ok' : 'join crit' }, g.join.ok ? 'вход ✓' : 'вход ✗') : null));
  });
}

// ── Действия ─────────────────────────────────────────
function showLogin() { const d = $('#login'); if (!d.open) { $('#login-error').textContent = ''; d.showModal(); $('#login-key').focus(); } }
$('#login-form').addEventListener('submit', async e => {
  e.preventDefault();
  const key = $('#login-key').value;
  try { await api('/api/login', { method: 'POST', body: JSON.stringify({ key }) }); $('#login-key').value = ''; $('#login').close(); await loadRole(); await load(); }
  catch (err) { $('#login-error').textContent = err.message; }
});
$('#login-demo').addEventListener('click', () => { $('#login').close(); useDemo('Демо-данные. Войдите, чтобы увидеть свои серверы.'); });
$('#logout').addEventListener('click', async () => { try { await api('/api/logout', { method: 'POST' }); } catch { /* всё равно показываем вход */ } showLogin(); });

let confirmAction = null;
function ask(text, fn) { confirmAction = fn; $('#confirm-text').textContent = text; $('#confirm').showModal(); }
$('#confirm-ok').addEventListener('click', async () => { $('#confirm').close(); const fn = confirmAction; confirmAction = null; if (fn) await fn(); });

$('#check-all').addEventListener('click', () => act(async () => { const r = await api('/api/check', { method: 'POST' }); toast(`Поставлено в очередь: ${Number(r.queued) || 0}`); }));
$('#unit-grid').addEventListener('click', e => {
  const b = e.target.closest('button[data-act]');
  if (!b) { const u = e.target.closest('.unit'); if (u) { select(u.dataset.id); openDetail(u.dataset.id); } return; }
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

// Игровая телеметрия в форме: значения из конфига хоста (в нём нет секретов — только имя env с паролем RCON)
function syncGameSource() {
  const src = $('#add-form').elements.g_tick_source.value;
  $$('#f-game .g-exporter').forEach(el => { el.hidden = src !== 'exporter'; });
  $$('#f-game .g-rcon').forEach(el => { el.hidden = src !== 'rcon'; });
}
function fillGame(m) {
  const f = $('#add-form').elements, g = m?.game ?? {};
  f.g_tick_source.value = ['off', 'exporter', 'rcon'].includes(g.tick_source) ? g.tick_source : 'off';
  f.g_tick_warn.value = String(Number(g.tick_warn) || 0);
  f.g_exporter_url.value = clip(g.exporter_url ?? '', 2048); f.g_exporter_metric.value = clip(g.exporter_metric ?? '', 128);
  f.g_rcon_port.value = String(Number(g.rcon_port) || 27015); f.g_rcon_command.value = g.rcon_command === 'tps' ? 'tps' : 'stats';
  f.g_rcon_password_env.value = clip(g.rcon_password_env ?? '', 45);
  f.g_join_check.checked = Boolean(g.join_check); f.g_expect_password.checked = Boolean(g.expect_password);
  // Список push-агентов для снимка процессов (имена — только как текст узлов)
  f.g_host_monitor_id.replaceChildren(h('option', { value: '' }, 'не связан'), ...state.monitors.filter(x => x.kind === 'push' && isId(x.id)).map(x => h('option', { value: x.id }, clip(x.name, 60))));
  f.g_host_monitor_id.value = isId(g.host_monitor_id ?? '') ? g.host_monitor_id : '';
  syncGameSource();
}
function gamePayload(f) {
  const src = f.get('g_tick_source');
  return { tick_source: src, tick_warn: Number(f.get('g_tick_warn')) || 0, ...(f.get('g_host_monitor_id') ? { host_monitor_id: f.get('g_host_monitor_id') } : {}), join_check: f.get('g_join_check') === 'on', expect_password: f.get('g_expect_password') === 'on',
    ...(src === 'exporter' ? { exporter_url: f.get('g_exporter_url'), exporter_metric: f.get('g_exporter_metric') } : {}),
    ...(src === 'rcon' ? { rcon_port: Number(f.get('g_rcon_port')), rcon_command: f.get('g_rcon_command'), rcon_password_env: f.get('g_rcon_password_env') } : {}) };
}
$('#add-form').addEventListener('change', e => { if (e.target.name === 'g_tick_source') syncGameSource(); });

// Форма добавления: поля зависят от типа проверки.
function syncKind() {
  const kind = $$('#add-form [name=kind]').find(r => r.checked)?.value ?? 'push';
  const t = $('#add-form').elements.target;
  $('#f-port').hidden = !['tcp', 'game'].includes(kind); $('#f-token').hidden = kind !== 'agent';
  $('#f-game').hidden = kind !== 'game'; if (kind === 'game') fillGame(editingId ? state.monitors.find(x => x.id === editingId) : null);
  if (kind === 'game' && !editingId && $('#add-form').elements.port.value === '22') $('#add-form').elements.port.value = '27015';
  if (kind === 'tcp' && !editingId && $('#add-form').elements.port.value === '27015') $('#add-form').elements.port.value = '22';
  $('#f-status').hidden = kind !== 'http'; $('#f-latency').hidden = kind === 'push';
  t.required = kind !== 'push';
  $('#target-label').textContent = { push: 'Описание (необязательно)', http: 'URL', tcp: 'IP или домен', agent: 'Адрес агента /health', game: 'IP или домен игрового сервера' }[kind];
  t.placeholder = { push: 'Windows 11 · билд-машина', http: 'https://example.com/health', tcp: 'db.example.com', agent: 'https://server.example.com/health', game: 'eu1.example.net (порт — query port, обычно 27015)' }[kind];
}
$('#add-form').addEventListener('change', e => { if (e.target.name === 'kind') syncKind(); });
let editingId = null;
function forecastText(f) {
  const n = v => Number.isFinite(Number(v)) ? Number(v) : null;
  if (f.trend === 'stable') return `${n(f.used) ?? '—'}% · стабильно`;
  if (f.trend !== 'growing' || n(f.eta_full_hours) === null) return `${n(f.used) ?? '—'}% · мало данных для прогноза`;
  const hrs = n(f.eta_full_hours), eta = hrs < 1 ? 'меньше часа' : hrs < 48 ? `~${Math.round(hrs)} ч` : `~${Math.round(hrs / 24)} дн`;
  return `${n(f.used)}% · +${n(f.slope_per_hour)}%/ч · заполнится через ${eta}${n(f.r2) < 0.6 ? ' (тренд неустойчивый)' : ''}`;
}
// Список «Зависит от»: только существующие серверы, кроме самого себя. Значения — id из snapshot (проверены isId).
function fillDepends(selfId = null, current = null) {
  const sel = $('#add-form').elements.depends_on; if (!sel) return;
  const opts = (state.monitors ?? []).filter(x => x.id !== selfId && isId(x.id)).map(x => h('option', { value: x.id }, clip(x.name, 60)));
  sel.replaceChildren(h('option', { value: '' }, '— нет —'), ...opts);
  sel.value = current && opts.some(o => o.value === current) ? current : '';
}
function openAdd() { if (demo) return toast('Это демо: войдите, чтобы добавлять хосты.'); editingId = null; $('#add-form').reset(); fillDepends(); $$('#add-form [name=kind]').forEach(r => { r.disabled = false; }); $('#add-title').textContent = 'Новый хост'; $('#add-submit').textContent = 'Добавить'; $('#add-error').textContent = ''; syncKind(); $('#add').showModal(); }
$('#add-host').addEventListener('click', openAdd);
// Редактирование: тип проверки менять нельзя (у push-агента сломался бы ключ), секреты не подставляем.
const EDIT_FIELDS = ['name', 'environment', 'target', 'port', 'interval_seconds', 'failure_threshold', 'cpu_warn', 'ram_warn', 'disk_warn', 'timeout_ms', 'latency_warn_ms', 'expected_status', 'recovery_threshold', 'repeat_minutes'];
function openEdit(m) {
  if (demo) return toast('Это демо: редактирование недоступно.');
  const f = $('#add-form'); f.reset(); editingId = m.id;
  $$('#add-form [name=kind]').forEach(r => { r.checked = r.value === m.kind; r.disabled = true; });
  fillDepends(m.id, m.depends_on);
  for (const k of EDIT_FIELDS) if (f.elements[k] && m[k] !== null && m[k] !== undefined) f.elements[k].value = String(m[k]);
  $('#add-title').textContent = `Редактировать · ${clip(m.name, 40)}`; $('#add-submit').textContent = 'Сохранить'; $('#add-error').textContent = '';
  syncKind(); if (m.kind === 'agent') f.elements.agent_token.placeholder = 'оставьте пустым, чтобы не менять';
  $('#add').showModal();
}
$('#add-form').addEventListener('submit', async e => {
  e.preventDefault();
  const f = new FormData(e.target), kind = f.get('kind');
  const num = k => Number(f.get(k));
  const payload = { name: f.get('name'), environment: f.get('environment'), target: f.get('target'), interval_seconds: num('interval_seconds'), failure_threshold: num('failure_threshold'),
    cpu_warn: num('cpu_warn'), ram_warn: num('ram_warn'), disk_warn: num('disk_warn'), timeout_ms: num('timeout_ms'), latency_warn_ms: num('latency_warn_ms'), expected_status: num('expected_status'), recovery_threshold: num('recovery_threshold'), repeat_minutes: num('repeat_minutes'), depends_on: f.get('depends_on') || null };
  if (!editingId) payload.kind = kind;
  if (kind === 'tcp' || kind === 'game') payload.port = num('port');
  if (kind === 'game') payload.game = gamePayload(f);
  if (kind === 'agent' && f.get('agent_token')) payload.agent_token = f.get('agent_token');
  try {
    if (editingId) {
      if (!isId(editingId)) return;
      await api(`/api/monitors/${editingId}`, { method: 'PUT', body: JSON.stringify(payload) });
      $('#add').close(); toast('Сохранено'); await load(); if ($('#detail').open) openDetail(editingId); return;
    }
    const r = await api('/api/monitors', { method: 'POST', body: JSON.stringify(payload) });
    $('#add').close(); toast('Хост добавлен');
    if (kind === 'push' && r.push_key) showKey(r.id, r.push_key);
    await load();
  } catch (err) { if (err instanceof AuthError) { $('#add').close(); showLogin(); } else $('#add-error').textContent = err.message; }
});

// Ключ и команды установки: проверяем формат, вставляем только как текст.
// key = null — только ID и команды (из окна хоста): ключ повторно не показывается, он хранится на хосте.
function showKey(id, key) {
  if (!isId(id) || (key !== null && !/^[a-f\d]{64}$/.test(String(key)))) return toast('Сервер вернул ключ в неожиданном формате.', true);
  const origin = /^https?:\/\/[^\s'"`;|&$\\]+$/.test(state?.settings?.origin ?? '') ? state.settings.origin : location.origin;
  $('#key-title').textContent = key ? 'Ключ push-агента' : 'Установка агента';
  $('#key-secret').hidden = !key; $('#key-nokey').hidden = Boolean(key);
  $('#key-id').value = id;
  $('#key-value').value = key ?? '';
  $('#key-linux').textContent = `curl -fsSL --proto '=https' ${origin}/install/linux.sh -o install.sh\nsudo bash install.sh --url ${origin} --id ${id}`;
  $('#key-windows').textContent = `iwr ${origin}/install/windows.ps1 -OutFile install.ps1\npowershell -ExecutionPolicy Bypass -File .\\install.ps1 -Url ${origin} -Id ${id}`;
  $('#key').showModal(); (key ? $('#key-value') : $('#key-id')).select();
}
document.addEventListener('click', async e => {
  const close = e.target.closest('[data-close]'); if (close) $(`#${close.dataset.close}`)?.close();
  const copy = e.target.closest('[data-copy]');
  if (copy) { try { await navigator.clipboard.writeText($(`#${copy.dataset.copy}`).value); toast('Скопировано'); } catch { toast('Не удалось скопировать — выделите вручную.', true); } }
});
// ── Gate ─────────────────────────────────────────────
function openGate(action, id) {
  if (!['ssh', 'desktop'].includes(action) || !isId(id)) return;
  if (demo) return toast('Это демо: войдите, чтобы открыть хост в Gate.');
  // Переход на собственную схему: если Gate не установлен, браузер просто ничего не сделает
  location.href = `gate://${action}/${id}`;
}
async function gateList() {
  const list = await api('/api/gate/tokens');
  $('#gate-list').replaceChildren(...(list.length ? list.slice(0, 20).map(t => {
    const b = h('button', { type: 'button', class: 'btn danger-outline' }, 'Отозвать');
    b.addEventListener('click', () => ask(`Отозвать токен «${clip(t.name, 40)}»? Gate на этом устройстве перестанет видеть статусы.`, () => act(async () => { if (isId(t.id)) await api(`/api/gate/tokens/${t.id}`, { method: 'DELETE' }); await gateList(); }, 'Токен отозван')));
    return h('li', {}, h('span', {}, clip(t.name, 40)), h('time', {}, t.last_used ? `был ${ago(Date.now() - t.last_used)} назад` : 'не использовался'), b);
  }) : [h('li', { class: 'muted' }, 'Токенов пока нет.')]));
}
$('#open-gate').addEventListener('click', async () => {
  if (demo) return toast('Это демо: войдите, чтобы управлять токенами Gate.');
  $('#gate-new').hidden = true; $('#gate-token').value = ''; $('#gate-name').value = '';
  try { await gateList(); $('#gate').showModal(); } catch (e) { if (e instanceof AuthError) return showLogin(); toast(e.message, true); }
});
$('#gate-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const r = await api('/api/gate/tokens', { method: 'POST', body: JSON.stringify({ name: $('#gate-name').value }) });
    if (!/^gate_[a-f\d]{64}$/.test(String(r.token))) return toast('Сервер вернул токен в неожиданном формате.', true);
    $('#gate-token').value = r.token; $('#gate-new').hidden = false; $('#gate-name').value = ''; $('#gate-token').select();
    await gateList();
  } catch (err) { toast(err.message, true); }
});
// Токен не остаётся в DOM после закрытия окна
$('#gate').addEventListener('close', () => { $('#gate-token').value = ''; $('#gate-new').hidden = true; });

// ── Доступ: роли, токены, сессии (только admin) ─────
const fmtDate = ts => ts ? new Date(ts).toLocaleDateString('ru-RU') : 'бессрочно';
async function accessList() {
  const [tokens, sessions] = await Promise.all([api('/api/access/tokens'), api('/api/access/sessions')]);
  $('#access-tokens').replaceChildren(...(tokens.length ? tokens.slice(0, 50).map(t => {
    const b = h('button', { type: 'button', class: 'btn danger-outline' }, 'Отозвать');
    b.addEventListener('click', () => ask(`Отозвать токен «${clip(t.name, 40)}»? Все его сессии закроются сразу.`, () => act(async () => { if (isId(t.id)) await api(`/api/access/tokens/${t.id}`, { method: 'DELETE' }); await accessList(); }, 'Токен отозван')));
    return h('li', { class: t.expired ? 'muted' : '' }, h('span', {}, `${clip(t.role, 10)} · ${clip(t.name, 40)}`), h('time', {}, t.expired ? 'истёк' : `до ${fmtDate(t.expires_at)} · ${t.last_used ? `был ${ago(Date.now() - t.last_used)} назад` : 'не использовался'}`), b);
  }) : [h('li', { class: 'muted' }, 'Токенов пока нет: вход только по ACCESS_KEY.')]));
  $('#access-sessions').replaceChildren(...sessions.slice(0, 100).map(x => {
    const b = x.current ? h('span', { class: 'muted' }, 'этот браузер') : h('button', { type: 'button', class: 'btn danger-outline' }, 'Закрыть');
    if (!x.current) b.addEventListener('click', () => act(async () => { if (isId(x.sid)) await api(`/api/access/sessions/${x.sid}`, { method: 'DELETE' }); await accessList(); }, 'Сессия закрыта'));
    return h('li', {}, h('span', {}, `${clip(x.role, 10)} · ${clip(x.label, 40)}`), h('time', {}, `${clip(x.ip, 45)} · активна ${ago(Date.now() - x.last_seen)} назад`), b);
  }));
}
$('#open-access').addEventListener('click', async () => {
  if (demo) return toast('Это демо: войдите, чтобы управлять доступом.');
  $('#access-new').hidden = true; $('#access-token').value = '';
  try { await accessList(); $('#access').showModal(); } catch (e) { if (e instanceof AuthError) return showLogin(); toast(e.message, true); }
});
$('#access-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const r = await api('/api/access/tokens', { method: 'POST', body: JSON.stringify({ name: $('#access-name').value, role: $('#access-role').value, days: Number($('#access-days').value) }) });
    if (!/^sw_[a-f\d]{64}$/.test(String(r.token))) return toast('Сервер вернул токен в неожиданном формате.', true);
    $('#access-token').value = r.token; $('#access-new').hidden = false; $('#access-name').value = ''; $('#access-token').select();
    await accessList();
  } catch (err) { toast(err.message, true); }
});
$('#access-revoke-others').addEventListener('click', () => ask('Закрыть все остальные сессии? Все, кроме вас, должны будут войти заново.', () => act(async () => { const r = await api('/api/access/sessions/revoke-others', { method: 'POST' }); toast(`Закрыто сессий: ${Number(r.revoked) || 0}`); await accessList(); })));
// Токен не остаётся в DOM после закрытия окна
$('#access').addEventListener('close', () => { $('#access-token').value = ''; $('#access-new').hidden = true; });

// Ключ не должен висеть в DOM после закрытия окна любым способом (Esc тоже).
$('#key').addEventListener('close', () => { $('#key-value').value = ''; $('#key-id').value = ''; });

// ── Статус-страница ──────────────────────────────────
// Строки таблицы строятся из snapshot; публичное название по умолчанию пустое — внутреннее имя не подставляем.
async function statusSummary() {
  if (demo) return;
  try {
    const c = await api('/api/status-page');
    $('#sp-summary').textContent = c.enabled ? `Включена · сервисов: ${(c.items ?? []).length}` : 'Выключена. Публичная страница для игроков: только то, что вы вынесете на витрину.';
    $('#sp-link').hidden = !c.enabled;
  } catch { /* нет прав или нет связи — панель остаётся с подсказкой */ }
}
$('#open-status').addEventListener('click', async () => {
  if (demo) return toast('Это демо: войдите, чтобы настроить статус-страницу.');
  try {
    const c = await api('/api/status-page'), f = $('#status-form');
    f.elements.enabled.checked = Boolean(c.enabled); f.elements.title.value = clip(c.title, 60); f.elements.announcement.value = clip(c.announcement, 280);
    const byId = new Map((c.items ?? []).map(i => [i.monitor_id, i]));
    $('#status-rows').replaceChildren(...state.monitors.filter(m => isId(m.id)).map(m => {
      const it = byId.get(m.id);
      return h('tr', { 'data-id': m.id },
        h('td', {}, h('input', { type: 'checkbox', name: 'on', checked: Boolean(it), 'aria-label': `Показать ${clip(m.name, 40)}` })),
        h('td', {}, clip(m.name, 40)),
        h('td', {}, h('input', { name: 'label', maxlength: 60, value: it?.label ?? '', placeholder: 'EU #1 · Survival' })),
        h('td', {}, h('input', { name: 'group', maxlength: 40, value: it?.group ?? '', placeholder: 'Европа' })),
        h('td', {}, m.kind === 'game' ? h('input', { type: 'checkbox', name: 'players', checked: Boolean(it?.show_players), 'aria-label': 'Показывать онлайн' }) : '—'));
    }));
    $('#status-cfg').showModal();
  } catch (e) { if (e instanceof AuthError) return showLogin(); toast(e.message, true); }
});
$('#status-form').addEventListener('submit', async e => {
  e.preventDefault();
  const f = $('#status-form');
  const items = $$('#status-rows tr').filter(tr => tr.querySelector('[name=on]').checked).map(tr => ({ monitor_id: tr.dataset.id, label: tr.querySelector('[name=label]').value, group: tr.querySelector('[name=group]').value, show_players: Boolean(tr.querySelector('[name=players]')?.checked) }));
  try {
    await api('/api/status-page', { method: 'PUT', body: JSON.stringify({ enabled: f.elements.enabled.checked, title: f.elements.title.value, announcement: f.elements.announcement.value, items }) });
    $('#status-cfg').close(); toast('Статус-страница сохранена'); statusSummary();
  } catch (err) { toast(err.message, true); }
});

// ── Выбор карточки (как выделение юнита) ────────────
function select(id) {
  selected = id;
  $$('.unit').forEach(u => u.classList.toggle('selected', u.dataset.id === id));
  $$('#minimap .cell').forEach(c => c.classList.toggle('selected', c.dataset.map === id));
}
function move(step) {
  const cards = $$('.unit'); if (!cards.length) return;
  const i = cards.findIndex(u => u.dataset.id === selected);
  const next = cards[(i + step + cards.length) % cards.length] ?? cards[0];
  select(next.dataset.id); next.focus({ preventScroll: true }); next.scrollIntoView({ block: 'nearest' });
}
$('#unit-grid').addEventListener('focusin', e => { const u = e.target.closest('.unit'); if (u) select(u.dataset.id); });

// ── Быстрые действия ────────────────────────────────
function checkHost(m) {
  if (m.kind === 'push') return toast('Push-агент присылает данные сам — проверять нечего.');
  act(() => api(`/api/monitors/${m.id}/check`, { method: 'POST' }), `Проверка ${clip(m.name, 30)} запущена`);
}
function togglePause(m) {
  const on = m.enabled === false;
  act(() => api(`/api/monitors/${m.id}`, { method: 'PUT', body: JSON.stringify({ enabled: on }) }), on ? `${clip(m.name, 30)}: проверки возобновлены` : `${clip(m.name, 30)}: на паузе`);
}
function ackFor(m) {
  const i = (state.incidents ?? []).find(x => !x.ended_at && !x.acknowledged && (x.monitor_id === m.id || x.name === m.name));
  if (!i) return toast('У этого хоста нет непринятых инцидентов.');
  if (demo) { i.acknowledged = 1; render(); return toast('Инцидент принят (демо).'); }
  if (isId(i.id)) act(() => api(`/api/incidents/${i.id}/ack`, { method: 'POST' }), 'Инцидент принят. Проверки продолжаются.');
}

// ── Окно хоста ──────────────────────────────────────
let detailId = null, detailRange = '1h', detailSeq = 0;
async function openDetail(id, range = detailRange) {
  const m = state.monitors.find(x => x.id === id); if (!m) return;
  detailId = id; detailRange = range;
  const seq = ++detailSeq; // защита от гонки: ответ старого запроса не перезапишет новый
  let detail;
  try { detail = demo ? demoDetail(m, range) : await api(`/api/monitors/${encodeURIComponent(id)}/detail?range=${encodeURIComponent(range)}`); }
  catch (e) { if (e instanceof AuthError) return showLogin(); return toast(e.message, true); }
  if (seq !== detailSeq) return;
  const mm = detail.monitor ?? m, mt = mm.result?.metrics ?? {};
  renderHids(detail, mm);
  renderInventory(mm, seq);
  $('#detail-kind').textContent = `${{ push: 'PUSH-АГЕНТ', agent: 'PULL-АГЕНТ', http: 'HTTP', tcp: 'TCP', game: 'ИГРОВОЙ · A2S' }[mm.kind] ?? 'ПРОВЕРКА'} · ${String(mm.environment ?? '').toUpperCase()}`;
  $('#detail-title').textContent = clip(mm.name, 80);
  $('#detail-sub').textContent = `${LABEL[mm.status] ?? mm.status} · ${clip(mm.result?.detail ?? '', 120)}`;
  $$('#detail .ranges button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.range === range)));
  const btn = (label, fn, cls = '') => { const b = h('button', { type: 'button', class: `btn ${cls}` }, label); b.addEventListener('click', fn); return b; };
  $('#detail-actions').replaceChildren(...[
    mm.kind !== 'push' ? btn('Проверить · c', () => checkHost(mm)) : null,
    btn('Редактировать · e', () => openEdit(mm)),
    btn(mm.enabled === false ? 'Запустить · p' : 'Пауза · p', () => togglePause(mm)),
    btn(`Техработы · m${mm.maintenance?.mode && mm.maintenance.mode !== 'off' ? ' ●' : ''}`, () => openMaint(mm)),
    // Пауза только оповещений (как кнопка в Telegram): проверки и инциденты продолжаются
    isId(mm.id) ? (mm.muted_until > Date.now()
      ? btn(`🔕 до ${new Date(mm.muted_until).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' })} · снять`, () => act(async () => { await api(`/api/monitors/${mm.id}/mute`, { method: 'POST', body: JSON.stringify({ minutes: 0 }) }); }, 'Оповещения снова включены'))
      : btn('Тишина 1 ч', () => act(async () => { await api(`/api/monitors/${mm.id}/mute`, { method: 'POST', body: JSON.stringify({ minutes: 60 }) }); }, 'Оповещения на паузе 1 ч. Проверки продолжаются.'))) : null,
    // Runbooks: имена объявил сам хост (его локальный allowlist); запуск — operator, с подтверждением и аудитом
    ...(mm.kind === 'push' && allowed('operator') && Array.isArray(mt.runbooks) ? mt.runbooks.filter(n => /^[a-z0-9][a-z0-9_-]{0,47}$/.test(n)).slice(0, 8).map(n => btn(`▶ ${n}`, () => ask(`Выполнить «${n}» на «${clip(mm.name, 60)}»? Действие уйдёт агенту при следующей связи и попадёт в журнал аудита.`, () => act(async () => { await api(`/api/monitors/${mm.id}/runbooks/${n}`, { method: 'POST', body: JSON.stringify({ confirm: n }) }); }, `«${n}» отправлен агенту, результат — в журнале`)), 'warn-outline')) : []),
    mm.kind === 'push' && isId(mm.id) ? btn('Установка агента', () => showKey(mm.id, null)) : null,
    mm.kind === 'push' ? btn('Сменить ключ', () => ask(`Выпустить новый ключ для «${clip(mm.name, 60)}»? Старый перестанет работать сразу.`, () => act(async () => { const r = await api(`/api/monitors/${mm.id}/push-key`, { method: 'POST' }); showKey(mm.id, r.push_key); }))) : null,
    // Gate: ссылка несёт только id хоста; адрес и креды Gate берёт из своего каталога и спрашивает подтверждение
    mm.kind === 'push' && isId(mm.id) ? btn('SSH в Gate', () => openGate('ssh', mm.id)) : null,
    mm.kind === 'push' && isId(mm.id) && (mt.gate?.rdp === 'loopback' || (mt.platform === 'win32' && mt.gate?.rdp === 'public')) ? btn('Рабочий стол в Gate', () => openGate('desktop', mm.id)) : null,
    btn('Удалить', () => ask(`Удалить «${clip(mm.name, 60)}» вместе с историей? Это не отменить.`, () => act(async () => { await api(`/api/monitors/${mm.id}`, { method: 'DELETE' }); $('#detail').close(); }, 'Хост удалён')), 'danger-outline')].filter(Boolean));
  const pts = Array.isArray(detail.series?.points) ? detail.series.points : [];
  const charts = [['cpu', 'CPU', '%', mm.cpu_warn, 100], ['ram', 'RAM', '%', mm.ram_warn, 100], ['disk', 'Диск', '%', mm.disk_warn, 100], ['latency', 'Отклик', 'мс', mm.latency_warn_ms, null]]
    .filter(([k]) => pts.some(p => typeof p[k] === 'number') && !(k === 'latency' && mm.kind === 'push'));
  $('#detail-charts').replaceChildren(...(charts.length ? charts.map(c => chart(pts, ...c)) : [h('p', { class: 'muted' }, 'Пока нет данных за этот период.')]));
  // Метаданные хоста и полный список служб/томов
  const meta = [
    // ID проверки нужен установщику агента (--id); это не секрет
    ['ID проверки', mm.kind === 'push' && isId(mm.id) ? mm.id : null],
    ['Хост', [mt.hostname, mt.os].filter(Boolean).join(' · ')], ['Версия агента', mt.agent_version], ['Load 1/5/15', Array.isArray(mt.load) ? mt.load.map(Number).join(' / ') : null],
    ['Загрузка', Number.isInteger(mt.uptime_seconds) ? ago(mt.uptime_seconds * 1000) : null], ['Последний пакет', mm.kind === 'push' ? (mm.last_push ? `${ago(Date.now() - mm.last_push)} назад` : 'ещё нет') : null],
    ['Интервал', `${Number(mm.interval_seconds) || '—'} с · тревога после ${Number(mm.failure_threshold) || '—'} ошибок`], ['Пороги', `CPU ${mm.cpu_warn}% · RAM ${mm.ram_warn}% · диск ${mm.disk_warn}%`],
    ['Техработы', maintText(mm.maintenance)],
    // Прогноз заполнения: числа с сервера, в DOM — только textContent
    ...(Array.isArray(mm.forecast) ? mm.forecast.slice(0, 8).map(f => [`Прогноз ${clip(f.mount, 30)}`, forecastText(f)]) : []),
    ...(mt.game ? [['Сервер', clip(mt.game.name, 80)], ['Игра', clip(mt.game.game, 64)], ['Карта', clip(mt.game.map, 64)], ['Игроки', `${mt.game.players}/${mt.game.max_players}${mt.game.bots ? ` (ботов ${mt.game.bots})` : ''}`], ['Пароль / VAC', `${mt.game.password ? 'да' : 'нет'} / ${mt.game.vac ? 'да' : 'нет'}`], ['Адрес', `${clip(mm.target, 60)}:${Number(mm.port)}`], ['Снимок при просадке', mt.game.snapshot ? clip(mt.game.snapshot, 160) : null]] : []),
    ...(Array.isArray(mt.disks) ? mt.disks.slice(0, 32).map(d => [`Том ${clip(d.mount, 40)}`, `${pct(d.used) ?? '—'}%${typeof d.total_gb === 'number' ? ` из ${Math.round(d.total_gb)} ГБ` : ''}`]) : []),
    ...(Array.isArray(mt.services) ? mt.services.slice(0, 64).map(sv => [`Служба ${clip(sv.name, 40)}`, clip(sv.status ?? sv.state, 20)]) : [])
  ].filter(([, v]) => v !== null && v !== undefined && v !== '');
  const soon = new Set((mm.forecast ?? []).filter(f => f.trend === 'growing' && f.eta_full_hours <= 48).map(f => `Прогноз ${clip(f.mount, 30)}`));
  $('#detail-meta').replaceChildren(...meta.map(([k, v]) => h('li', { class: /^Служба/.test(k) ? (RUNNING.has(String(v).toLowerCase()) ? 'ok' : 'crit') : soon.has(k) ? 'crit' : '' }, h('span', {}, k), h('b', {}, String(v)))));
  const checks = Array.isArray(detail.checks) ? detail.checks.slice(0, 15) : [];
  $('#detail-checks').replaceChildren(...(checks.length ? checks.map(c => h('li', { class: c.status === 'down' ? 'crit' : c.status === 'degraded' ? 'warn' : 'ok' },
    h('time', {}, new Date(c.ts).toLocaleTimeString('ru-RU')), h('span', {}, clip(c.detail, 80)), h('b', {}, c.latency != null && mm.kind !== 'push' ? `${Math.round(c.latency)} мс` : ''))) : [h('li', { class: 'muted' }, 'Проверок ещё не было.')]));
  gamePanel(mm, seq);
  logsFor(mm);
  if (!$('#detail').open) $('#detail').showModal();
}
// Игровой SDK: онлайн, матчмейкинг, «карта» игроков по регионам, топ крэшей, ключи
async function gamePanel(mm, seq) {
  const box = $('#detail-game'), body = $('#detail-game-body');
  box.hidden = mm.kind !== 'game' || demo;
  if (box.hidden) return body.replaceChildren();
  let t, keys;
  try { [t, keys] = await Promise.all([api(`/api/game/${encodeURIComponent(mm.id)}/telemetry`), api(`/api/game/${encodeURIComponent(mm.id)}/keys`).catch(() => ({ configured: false, forbidden: true }))]); }
  catch (e) { return body.replaceChildren(h('p', { class: 'muted' }, e instanceof AuthError ? 'Нужен вход.' : clip(e.message, 120))); }
  if (seq !== detailSeq) return;
  const parts = [];
  const l = t.latest;
  if (l) {
    const mmText = l.matchmaking ? `очередь ${Number(l.matchmaking.queue) || 0} · ожидание p50 ${Math.round((Number(l.matchmaking.wait_ms_p50) || 0) / 1000)} с / p95 ${Math.round((Number(l.matchmaking.wait_ms_p95) || 0) / 1000)} с` : 'нет данных';
    parts.push(h('ul', { class: 'kv' }, h('li', {}, h('span', {}, 'Онлайн (CCU)'), h('b', {}, String(Number(l.ccu) || 0))), h('li', {}, h('span', {}, 'Матчмейкинг'), h('b', {}, mmText)), h('li', {}, h('span', {}, 'Обновлено'), h('b', {}, `${ago(Date.now() - l.ts)} назад`))));
    const regions = (Array.isArray(l.regions) ? l.regions : []).slice().sort((a, b) => b.players - a.players).slice(0, 16);
    const max = Math.max(1, ...regions.map(r => Number(r.players) || 0));
    parts.push(h('ol', { class: 'regions', 'aria-label': 'Игроки по регионам' }, ...regions.map(r => { const bar = h('i'); bar.style.setProperty('--v', `${Math.round(100 * (Number(r.players) || 0) / max)}%`); return h('li', {}, h('span', {}, clip(r.region, 20)), bar, h('b', {}, `${Number(r.players) || 0} · ${r.ping_ms_p50 != null ? `${Number(r.ping_ms_p50)} мс` : '—'}`)); })));
  } else parts.push(h('p', { class: 'muted' }, 'SDK сервера игры ещё не присылал данные. Инструкция: docs/game-sdk.md'));
  const crashes = Array.isArray(t.crashes) ? t.crashes.slice(0, 8) : [];
  if (crashes.length) parts.push(h('ol', { class: 'checks', 'aria-label': 'Крэши клиента' }, ...crashes.map(c => h('li', { class: 'crit' }, h('time', {}, new Date(c.last_seen).toLocaleTimeString('ru-RU')), h('span', {}, `${clip(c.sample?.type, 40)} · ${clip(c.sample?.platform, 10)} ${clip(c.sample?.version, 16)}`), h('b', {}, `×${Number(c.count) || 0}`)))));
  const issue = h('button', { type: 'button', class: 'btn' }, keys.configured ? 'Перевыпустить ключи SDK' : 'Выпустить ключи SDK');
  issue.addEventListener('click', () => ask(keys.configured ? 'Перевыпустить ключи SDK? Старые перестанут работать сразу.' : 'Выпустить ключи SDK для этого сервера?', () => act(async () => {
    const k = await api(`/api/game/${encodeURIComponent(mm.id)}/keys`, { method: 'POST' });
    const field = (label, value) => h('label', {}, label, h('input', { readonly: '', value: String(value) }));
    body.append(h('div', { class: 'sdk-keys' }, h('p', { class: 'hint' }, 'Серверный ключ показывается один раз: только в конфиг выделенного сервера, никогда в клиентский билд.'), field('Серверный ключ (секрет)', k.server_key), field('Клиентский ключ (публичный, только крэши)', k.client_key), field('ID', mm.id)));
  })));
  if (!keys.forbidden) parts.push(h('div', { class: 'detail-actions' }, issue, keys.configured ? h('small', { class: 'muted' }, `Клиентский ключ: ${clip(keys.client_key, 40)}`) : null));
  body.replaceChildren(...parts.filter(Boolean));
}
// Журнал хоста: только текст узлов, поиск — слова (синтаксис FTS сервер не принимает)
// Окно хоста: конфиг сервера (инвентарь от агента). Сначала риски, потом паспорт, потом история.
// Нет прав (viewer) или старый агент — секция просто скрыта.
async function renderInventory(mm, seq) {
  const box = $('#detail-inv');
  if (mm.kind !== 'push' || demo) { box.hidden = true; return; }
  let inv;
  try { inv = await api(`/api/monitors/${encodeURIComponent(mm.id)}/inventory`); } catch { inv = null; }
  if (seq !== detailSeq) return;
  const li = (k, v, cls = '') => h('li', { class: cls }, h('span', {}, k), h('b', {}, v));
  if (!inv?.data) {
    box.hidden = !inv;
    $('#detail-inv-list').replaceChildren(li('Нет данных', 'агент 2.4+ присылает конфиг в течение часа после старта', 'warn'));
    $('#detail-inv-history').replaceChildren();
    return;
  }
  box.hidden = false;
  const d = inv.data, o = d.os ?? {}, rows = [];
  for (const r of (Array.isArray(inv.risks) ? inv.risks : [])) rows.push(li(r.level === 'crit' ? 'Риск' : 'Внимание', clip(r.text, 120), r.level === 'crit' ? 'crit' : 'warn'));
  if (!inv.risks?.length) rows.push(li('Риски в настройках', 'не найдены', 'ok'));
  rows.push(li('ОС', clip([o.name, o.version, o.build && `сборка ${o.build}`].filter(Boolean).join(' '), 80) || '—'));
  rows.push(li('Ядро', clip([o.kernel, o.arch, o.virt && o.virt !== 'none' ? o.virt : ''].filter(Boolean).join(' · '), 80) || '—'));
  rows.push(li('CPU', clip(`${d.cpu?.model ?? '—'} · ${d.cpu?.cores ?? '?'} яд. / ${d.cpu?.threads ?? '?'} пот.`, 100)));
  const gb = mb => Number.isInteger(mb) ? `${Math.round(mb / 102.4) / 10} ГБ` : '—';
  rows.push(li('RAM / swap', `${gb(d.memory?.total_mb)} / ${gb(d.memory?.swap_mb)}`));
  for (const v of (d.volumes ?? []).slice(0, 12)) rows.push(li(`Том ${clip(v.mount, 30)}`, `${clip(v.fs ?? '', 12)} · ${v.size_gb ?? '—'} ГБ`));
  for (const n of (d.net ?? []).slice(0, 8)) rows.push(li(`Сеть ${clip(n.name, 24)}`, clip((n.addrs ?? []).join(', '), 120)));
  if (o.timezone) rows.push(li('Часовой пояс', clip(o.timezone, 40)));
  const riskKeys = new Map((inv.risks ?? []).map(r => [r.key, r.level]));
  for (const st of (inv.settings ?? [])) rows.push(li(clip(st.label, 40), clip(st.value, 40), riskKeys.get(st.key) ?? ''));
  rows.push(li('Получено', `${ago(Date.now() - inv.received_at)} назад${inv.changed_at && inv.changed_at !== inv.first_at ? ` · изменён ${ago(Date.now() - inv.changed_at)} назад` : ''}`));
  $('#detail-inv-list').replaceChildren(...rows);
  const hist = Array.isArray(inv.history) ? inv.history.slice(0, 15) : [];
  $('#detail-inv-history').replaceChildren(...(hist.length ? hist.map(e => h('li', { class: 'warn' }, h('time', {}, new Date(e.at).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })), h('span', {}, clip((e.items ?? []).join(' · '), 300)), h('b', {}, ''))) : [h('li', { class: 'muted' }, 'Изменений не было с первого снимка.')]));
}
let logsHost = null;
async function logsFor(mm, q, priority) {
  const box = $('#detail-logs'); box.hidden = mm.kind !== 'push' || demo;
  if (box.hidden) return;
  if (logsHost !== mm.id) { logsHost = mm.id; $('#logs-form').reset(); }
  // При обновлении окна сохраняем введённый поиск
  const f = $('#logs-form').elements; q ??= f.q.value; priority ??= f.priority.value;
  const list = $('#detail-logs-list');
  let rows;
  try { rows = await api(`/api/monitors/${encodeURIComponent(mm.id)}/logs?limit=200&priority=${encodeURIComponent(priority)}&q=${encodeURIComponent(q)}`); }
  catch (e) { return list.replaceChildren(h('li', { class: 'muted' }, h('span', {}, e instanceof AuthError ? 'Нужен вход.' : clip(e.message, 120)))); }
  if (logsHost !== mm.id) return;
  list.replaceChildren(...(Array.isArray(rows) && rows.length ? rows.map(r => h('li', { class: `p${Math.max(0, Math.min(7, Number(r.priority) || 0))}` }, h('time', {}, new Date(r.ts).toLocaleTimeString('ru-RU')), h('b', {}, clip(r.unit, 40)), h('span', {}, clip(r.message, 300))))
    : [h('li', { class: 'muted' }, h('span', {}, q ? 'Ничего не найдено.' : 'Записей нет. Сбор журнала включается на хосте: AGENT_LOGS=1 (docs/host-logs.md).'))]));
}
$('#logs-form').addEventListener('submit', e => { e.preventDefault(); const m = state.monitors.find(x => x.id === logsHost); if (m) logsFor(m, e.target.elements.q.value, e.target.elements.priority.value); });
$('#detail').addEventListener('click', e => { const b = e.target.closest('button[data-range]'); if (b && detailId) openDetail(detailId, b.dataset.range); });
$('#detail').addEventListener('close', () => { detailId = null; const u = $$('.unit').find(x => x.dataset.id === selected); u?.focus({ preventScroll: true }); });
function maintText(w) {
  if (!w || w.mode === 'off') return 'нет';
  if (w.mode === 'once') return `${new Date(w.start_at).toLocaleString('ru-RU')} — ${new Date(w.end_at).toLocaleString('ru-RU')}`;
  const names = ['Вс', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб'];
  return `${(w.days ?? []).map(d => names[d] ?? '?').join(', ')} ${clip(w.start_time, 5)}–${clip(w.end_time, 5)} (${clip(w.timezone, 40)})`;
}
// SVG-график: линия среднего, полупрозрачная область максимума, пунктир порога. Только createElementNS.
function chart(points, key, label, unit, warn, fixedMax) {
  const W = 600, H = 110, pad = 4;
  const vals = points.map(p => (typeof p[key] === 'number' && Number.isFinite(p[key]) ? p[key] : null));
  const maxs = points.map(p => (typeof p[`${key}_max`] === 'number' && Number.isFinite(p[`${key}_max`]) ? p[`${key}_max`] : null));
  const present = vals.filter(v => v !== null), peak = Math.max(...maxs.filter(v => v !== null), ...present, 1);
  const top = fixedMax ?? Math.max(peak * 1.15, Number(warn) || 0);
  const x = i => pad + (W - 2 * pad) * (points.length > 1 ? i / (points.length - 1) : 0);
  const y = v => H - pad - (H - 2 * pad) * Math.min(1, Math.max(0, v / top));
  const path = arr => { let d = '', pen = false; arr.forEach((v, i) => { if (v === null) { pen = false; return; } d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`; pen = true; }); return d; };
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', class: 'chart-svg', 'aria-hidden': 'true' });
  for (const g of [0.25, 0.5, 0.75]) svg.append(s('line', { x1: 0, x2: W, y1: (H * g).toFixed(1), y2: (H * g).toFixed(1), class: 'grid' }));
  if (Number(warn) > 0 && Number(warn) <= top) svg.append(s('line', { x1: 0, x2: W, y1: y(Number(warn)).toFixed(1), y2: y(Number(warn)).toFixed(1), class: 'warnline' }));
  const tone = level(present.at(-1) ?? null, key === 'latency' ? Infinity : warn);
  svg.append(s('path', { d: path(maxs), class: 'max' }), s('path', { d: path(vals), class: `avg ${tone}` }));
  // Одиночные точки (соседи пустые) линией не видны — рисуем засечку
  vals.forEach((v, i) => { if (v !== null && vals[i - 1] == null && vals[i + 1] == null) svg.append(s('rect', { x: (x(i) - 2).toFixed(1), y: (y(v) - 2).toFixed(1), width: 4, height: 4, class: `dot ${tone}` })); });
  const last = present.at(-1), avg = present.length ? present.reduce((a, b) => a + b, 0) / present.length : null;
  const f = v => v === null || v === undefined ? '—' : `${Math.round(v)}${unit === '%' ? '%' : ` ${unit}`}`;
  return h('figure', { class: 'chart' }, h('figcaption', {}, h('b', {}, label), h('span', {}, `сейчас ${f(last)} · среднее ${f(avg)} · пик ${f(peak === 1 && !present.length ? null : peak)}`)), svg);
}
function demoDetail(m, range) {
  const n = { '1h': 60, '24h': 144, '7d': 168 }[range], step = { '1h': 60000, '24h': 600000, '7d': 3600000 }[range], now = Date.now(), mt = m.result?.metrics ?? {};
  const wave = (base, i, amp) => base === undefined ? null : Math.max(0, Math.min(100, base + Math.sin(i / 6) * amp + Math.sin(i * 1.7) * amp / 3));
  const points = Array.from({ length: n }, (_, i) => ({ ts: now - (n - i) * step, cpu: wave(mt.cpu, i, 12), cpu_max: wave(mt.cpu, i, 12) === null ? null : Math.min(100, wave(mt.cpu, i, 12) + 8), ram: wave(mt.ram, i, 4), ram_max: null, disk: wave(mt.disk, i, 0.5), disk_max: null, latency: m.kind === 'push' ? null : (m.result?.latency ?? 80) * (1 + Math.sin(i / 5) * 0.3), latency_max: null }));
  const checks = Array.from({ length: 15 }, (_, i) => ({ ts: now - i * 30000, status: i < 2 ? m.status : 'up', detail: i < 2 ? m.result?.detail : 'OK', latency: m.result?.latency }));
  return { monitor: m, series: { points }, checks };
}

// ── Техработы ───────────────────────────────────────
let maintId = null;
const localInput = ts => { const d = new Date(ts - new Date(ts).getTimezoneOffset() * 60000); return d.toISOString().slice(0, 16); };
function syncMaint() { const mode = $$('#maint-form [name=mode]').find(r => r.checked)?.value; $('#m-once').hidden = mode !== 'once'; $('#m-weekly').hidden = mode !== 'weekly'; }
function openMaint(m) {
  if (demo) return toast('Это демо: техработы недоступны.');
  const f = $('#maint-form'), w = m.maintenance ?? { mode: 'off' }; f.reset(); maintId = m.id;
  $$('#maint-form [name=mode]').forEach(r => { r.checked = r.value === (w.mode ?? 'off'); });
  const now = Date.now();
  f.elements.start_at.value = localInput(w.mode === 'once' ? w.start_at : now); f.elements.end_at.value = localInput(w.mode === 'once' ? w.end_at : now + 3600000);
  f.elements.timezone.value = w.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC';
  if (w.mode === 'weekly') { f.elements.start_time.value = w.start_time; f.elements.end_time.value = w.end_time; $$('#maint-form [name=days]').forEach(c => { c.checked = w.days.includes(Number(c.value)); }); }
  $('#maint-title').textContent = `Техработы · ${clip(m.name, 40)}`; $('#maint-error').textContent = ''; syncMaint(); $('#maint').showModal();
}
$('#maint-form').addEventListener('change', e => { if (e.target.name === 'mode') syncMaint(); });
$('#maint-form').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, mode = $$('#maint-form [name=mode]').find(r => r.checked)?.value ?? 'off';
  let maintenance = { mode: 'off' };
  if (mode === 'once') maintenance = { mode, start_at: new Date(f.elements.start_at.value).getTime(), end_at: new Date(f.elements.end_at.value).getTime() };
  if (mode === 'weekly') maintenance = { mode, days: $$('#maint-form [name=days]').filter(c => c.checked).map(c => Number(c.value)), start_time: f.elements.start_time.value, end_time: f.elements.end_time.value, timezone: f.elements.timezone.value };
  if (!isId(maintId)) return;
  try { await api(`/api/monitors/${maintId}`, { method: 'PUT', body: JSON.stringify({ maintenance }) }); $('#maint').close(); toast('Техработы сохранены'); await load(); if ($('#detail').open) openDetail(maintId); }
  catch (err) { if (err instanceof AuthError) { $('#maint').close(); showLogin(); } else $('#maint-error').textContent = err.message; }
});

// ── Тревога: звук и мигание вкладки при новом сбое ──
let sound = false, audio = null, seen = null, blinkTimer = null;
const baseTitle = document.title;
try { sound = localStorage.getItem('pulsewatch.deck.sound') === 'true'; } catch { /* приватный режим */ }
function setSound(on, test = true) {
  sound = on;
  try { localStorage.setItem('pulsewatch.deck.sound', String(on)); } catch { /* нет хранилища */ }
  // AudioContext можно запустить только после жеста пользователя — это и есть клик/клавиша
  if (on) { try { audio ??= new AudioContext(); audio.resume(); if (test) setTimeout(beep, 50); } catch { /* без звука */ } }
  $('#sound').textContent = on ? 'Звук: вкл' : 'Звук: выкл'; $('#sound').setAttribute('aria-pressed', String(on));
}
function beep() {
  if (!sound || !audio || audio.state !== 'running') return;
  // Два коротких тона, как сигнал «база атакована»
  [0, 0.18].forEach((t, i) => { const o = audio.createOscillator(), g = audio.createGain(); o.type = 'square'; o.frequency.value = i ? 520 : 780; o.connect(g); g.connect(audio.destination); g.gain.setValueAtTime(0.06, audio.currentTime + t); g.gain.exponentialRampToValueAtTime(0.001, audio.currentTime + t + 0.15); o.start(audio.currentTime + t); o.stop(audio.currentTime + t + 0.16); });
}
function blink(text) {
  stopBlink(); let on = false;
  blinkTimer = setInterval(() => { on = !on; document.title = on ? `⚠ ${text}` : baseTitle; }, 900);
}
function stopBlink() { if (blinkTimer) { clearInterval(blinkTimer); blinkTimer = null; document.title = baseTitle; } }
function alarmOnNew(incidents) {
  const open = incidents.filter(i => !i.ended_at);
  const keyOf = i => `${i.id}:${i.severity}`;
  if (seen) {
    const fresh = open.filter(i => !seen.has(keyOf(i)));
    if (fresh.length) { beep(); blink(`${clip(fresh[0].name, 30)}: ${fresh[0].severity === 'down' ? 'упал' : 'внимание'}`); }
  }
  seen = new Set(open.map(keyOf)); // первая загрузка — только запоминаем, без тревоги
}
$('#sound').addEventListener('click', () => setSound(!sound));
window.addEventListener('focus', stopBlink);
document.addEventListener('pointerdown', stopBlink);
$('#sound').textContent = sound ? 'Звук: вкл' : 'Звук: выкл'; $('#sound').setAttribute('aria-pressed', String(sound));
// После перезагрузки браузер не даёт звук без жеста: «разогреваем» AudioContext первым кликом по странице
if (sound) document.addEventListener('pointerdown', e => { if (!e.target.closest('#sound') && sound) setSound(true, false); }, { once: true });

$('#games').addEventListener('click', e => { const li = e.target.closest('[data-game]'); if (li) { select(li.dataset.game); openDetail(li.dataset.game); } });
$('#minimap').addEventListener('click', e => { const c = e.target.closest('[data-map]'); if (c) { select(c.dataset.map); openDetail(c.dataset.map); } });
$('#security').addEventListener('click', e => {
  const b = e.target.closest('[data-accept]'); if (!b) return;
  const m = state.monitors.find(x => x.id === b.dataset.accept); if (!m) return;
  if (demo) { const sec = m.result.metrics.security; sec.new_ports = []; sec.new_admins = []; render(); return toast('Принято как норма (демо).'); }
  ask(`Сделать текущие порты и администраторов «${clip(m.name, 40)}» эталоном? Отличия от него перестанут быть тревогой.`, () => act(() => api(`/api/monitors/${m.id}/security-baseline`, { method: 'POST' }), 'Эталон обновлён'));
});

// ── TV-режим: крупные карточки без кнопок для второго монитора / NOC-экрана. ?tv в адресе — для киоска.
function setTv(on) {
  document.body.classList.toggle('tv', on);
  $('#tv').setAttribute('aria-pressed', String(on));
  try { localStorage.setItem('pulsewatch.deck.tv', String(on)); } catch { /* нет хранилища */ }
}
$('#tv').addEventListener('click', () => setTv(!document.body.classList.contains('tv')));
{ let saved = false; try { saved = localStorage.getItem('pulsewatch.deck.tv') === 'true'; } catch { /* нет хранилища */ } setTv(new URLSearchParams(location.search).has('tv') || saved); }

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
  const anyDialog = $$('dialog').some(d => d.open);
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
  stopBlink();
  if (!state || typing || anyDialog || e.altKey) return;
  if (e.key === '/' || (e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey))) { e.preventDefault(); return openPalette(); }
  if (e.ctrlKey || e.metaKey) return;
  const m = state.monitors.find(x => x.id === selected);
  const keys = {
    j: () => move(1), k: () => move(-1),
    Enter: () => m && openDetail(m.id),
    a: () => m && ackFor(m), c: () => m && checkHost(m), e: () => m && openEdit(m), p: () => m && togglePause(m), m: () => m && openMaint(m),
    n: openAdd, s: () => setSound(!sound), t: () => setTv(!document.body.classList.contains('tv')), '?': () => $('#help').showModal()
  };
  // Стрелки — только когда фокус уже на карточке, чтобы не ломать прокрутку страницы
  if (document.activeElement?.classList.contains('unit') && ['ArrowDown', 'ArrowRight', 'ArrowUp', 'ArrowLeft'].includes(e.key)) { e.preventDefault(); return move(['ArrowDown', 'ArrowRight'].includes(e.key) ? 1 : -1); }
  if (/^[1-7]$/.test(e.key)) { e.preventDefault(); return setFilter(GROUPS[Number(e.key) - 1]); }
  if (keys[e.key]) { e.preventDefault(); keys[e.key](); }
});
$('#open-palette').addEventListener('click', () => state && openPalette());
$('#palette-input').addEventListener('input', e => paletteList(e.target.value));
$('#palette-input').addEventListener('keydown', e => { if (e.key === 'Enter') { const first = $('#palette-list li'); if (first) jump(first.dataset.id); } });
$('#palette-list').addEventListener('click', e => { const li = e.target.closest('li'); if (li) jump(li.dataset.id); });
$('#palette').addEventListener('click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
function setFilter(next) {
  filter = next;
  $$('.filters button').forEach(x => x.setAttribute('aria-pressed', String(x.dataset.filter === next)));
  render();
}
document.querySelector('.filters').addEventListener('click', e => { const b = e.target.closest('button[data-filter]'); if (b && state) setFilter(b.dataset.filter); });
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString('ru-RU'); }, 1000);
setInterval(() => { if (!demo && !document.hidden && !$('#login').open) load(); }, 5000);

// Демо-данные в формате push-агента (lib/ingest.mjs → sanitizeMetrics).
function demoData() {
  const now = Date.now();
  const hist = (badFrom, kind = 'down') => Array.from({ length: 36 }, (_, i) => ({ status: badFrom !== null && i >= badFrom ? kind : 'up' }));
  const mk = (name, kind, target, status, latency, detail, metrics, extra = {}) => ({ id: name, name, kind, target, status, enabled: true, result: { latency, detail, metrics }, uptime: 100, history: hist(null), cpu_warn: 90, ram_warn: 90, disk_warn: 90, latency_warn_ms: 800, interval_seconds: 30, failure_threshold: 2, environment: /win-desk|dev/.test(name) ? 'dev' : 'prod', maintenance: { mode: 'off' }, last_push: kind === 'push' ? now - 12000 : null, ...extra });
  const svc = (...list) => list.map(([name, status]) => ({ name, status }));
  return {
    now,
    engine: { last_tick: now - 2000 },
    monitors: [
      mk('game-eu-01', 'push', '', 'down', 0, 'Агент не присылает данные 140 с', { cpu: 97, ram: 88, disk: 71, platform: 'linux', hostname: 'game-eu-01', os: 'Ubuntu 24.04.1 LTS', uptime_seconds: 86400 * 3, disks: [{ mount: '/', used: 71, total_gb: 160 }, { mount: '/srv/game', used: 64, total_gb: 480 }], services: svc(['ssh', 'active'], ['gameserver', 'failed'], ['ufw', 'active']), failed_units: ['gameserver.service'], security: { auth_failed: 214, failed_ips: ['203.0.113.24', '198.51.100.7', '192.0.2.99'], listen_ports: [22, 27015], admins: ['ubuntu'], firewall: 'active', new_ports: [], new_admins: [] } }, { uptime: 98.61, history: hist(32), last_push: now - 140000 }),
      mk('win-build-01', 'push', '', 'degraded', 0, 'Диск: 94% · Службы не работают: Spooler · Ждёт перезагрузки', { cpu: 41, ram: 72, disk: 94, platform: 'win32', hostname: 'WIN-BUILD-01', os: 'Windows 11 Pro 24H2', uptime_seconds: 86400 * 12, disks: [{ mount: 'C:', used: 58, total_gb: 512 }, { mount: 'D:', used: 94, total_gb: 2000 }], services: svc(['W32Time', 'running'], ['TeamCity', 'running'], ['WinDefend', 'running'], ['Spooler', 'stopped']), failed_units: ['Spooler'], pending_reboot: true, event_errors: 2, security: { auth_failed: 6, rdp_failed: 6, failed_ips: ['198.51.100.7'], listen_ports: [3389, 4444, 8111], admins: ['Administrator', 'builder'], firewall: 'active', defender: 'on', new_ports: [4444], new_admins: [] } }, { history: hist(30, 'degraded') }),
      mk('hub-01', 'push', '', 'up', 0, 'Агент на связи · OK', { cpu: 12, ram: 38, disk: 33, platform: 'linux', hostname: 'hub-01', os: 'Ubuntu 24.04.1 LTS', uptime_seconds: 86400 * 41, disks: [{ mount: '/', used: 33, total_gb: 80 }, { mount: '/var/lib', used: 47, total_gb: 200 }], services: svc(['stackwatch', 'active'], ['caddy', 'active'], ['ssh', 'active'], ['ufw', 'active']), security: { auth_failed: 12, failed_ips: ['203.0.113.24'], listen_ports: [22, 80, 443], admins: ['ubuntu'], firewall: 'active', new_ports: [], new_admins: [] } }),
      mk('db-01', 'push', '', 'up', 0, 'Агент на связи · OK', { cpu: 64, ram: 81, disk: 41, platform: 'linux', hostname: 'db-01', os: 'Ubuntu 24.04.1 LTS', uptime_seconds: 86400 * 19, disks: [{ mount: '/', used: 41, total_gb: 80 }, { mount: '/var/lib/postgresql', used: 79, total_gb: 1000 }], services: svc(['postgresql', 'active'], ['pgbouncer', 'active'], ['ssh', 'active']) }),
      mk('win-desk-02', 'push', '', 'up', 0, 'Агент на связи · OK', { cpu: 23, ram: 61, disk: 66, platform: 'win32', hostname: 'DESK-02', os: 'Windows 11 Pro 24H2', uptime_seconds: 3600 * 7, disks: [{ mount: 'C:', used: 66, total_gb: 1000 }], services: svc(['WinDefend', 'running'], ['sshd', 'running'], ['wuauserv', 'running']), security: { auth_failed: 0, rdp_failed: 0, failed_ips: [], listen_ports: [22], admins: ['Administrator'], firewall: 'active', defender: 'on', new_ports: [], new_admins: [] } }),
      mk('api-public', 'http', 'https://api.example.net/health', 'up', 112, 'HTTP 200 · OK', null, { uptime: 99.97 }),
      mk('EU-1 · Survival', 'game', 'eu1.example.net', 'down', null, 'Нет ответа A2S за 5 с', null, { uptime: 98.4, history: hist(33), port: 27015 }),
      mk('EU-2 · Arena', 'game', 'eu2.example.net', 'degraded', 31, '40/40 · de_harbor · Сервер заполнен', { game: { name: 'EU-2 Arena | 128 tick', map: 'de_harbor', game: 'Counter-Strike 2', players: 40, max_players: 40, bots: 0, vac: true, password: false } }, { port: 27015, history: hist(34, 'degraded') }),
      mk('US-1 · Arena', 'game', 'us1.example.net', 'up', 118, '12/40 · de_canyon', { game: { name: 'US-1 Arena', map: 'de_canyon', game: 'Counter-Strike 2', players: 12, max_players: 40, bots: 2, vac: true, password: false } }, { port: 27015 })
    ],
    incidents: [
      { id: 'i1', name: 'game-eu-01', severity: 'down', started_at: now - 6 * 60000, ended_at: null, detail: 'gameserver.service: exit-code 137 (OOM killer)', acknowledged: 0 },
      { id: 'i2', name: 'EU-1 · Survival', severity: 'down', started_at: now - 5 * 60000, ended_at: null, detail: 'Нет ответа A2S за 5 с', acknowledged: 0 },
      { id: 'i3', name: 'win-build-01', severity: 'degraded', started_at: now - 34 * 60000, ended_at: null, detail: 'Диск D: 94% · порог 90%', acknowledged: 1 },
      { id: 'i4', name: 'api-public', severity: 'down', started_at: now - 190 * 60000, ended_at: now - 186 * 60000, detail: 'HTTP 502, ожидается 200', acknowledged: 1 }
    ],
  };
}

load().then(statusSummary);
