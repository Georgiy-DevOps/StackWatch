// Детект аномалий входа: «этот игрок раньше всегда заходил из Москвы, а сейчас — из другой
// страны в 4 утра и сразу в админку». Профиль строится по истории, тревожит только новое.
//
// Источники:
//  - хосты (агент): успешные входы SSH/RDP (пользователь, IP) и sudo (кто → под кем);
//  - панель StackWatch: успешные входы (IP).
// Сигналы: новая сеть для пользователя (ASN, если задан ASN_DB, иначе /24 или /48),
// вход в «тихие часы», sudo от пользователя, которого не было в профиле.
// Первые LOGIN_LEARN_DAYS (7) дней — обучение без алертов. Команды sudo НЕ собираются:
// в них бывают пароли и токены в аргументах.
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';

const str = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max) : null;
const USER_RE = /^[A-Za-z0-9._$\\@-]{1,64}$/;

export function sanitizeLogins(sec) {
  if (!sec || typeof sec !== 'object') return {};
  const out = {};
  if (Array.isArray(sec.logins)) out.logins = sec.logins.slice(0, 20).map(l => ({ user: str(l?.user, 64), ip: typeof l?.ip === 'string' && isIP(l.ip) ? l.ip : null, method: ['publickey', 'password', 'keyboard-interactive', 'rdp', 'network', 'other'].includes(l?.method) ? l.method : 'other' })).filter(l => l.user && USER_RE.test(l.user));
  if (Array.isArray(sec.sudo)) out.sudo = sec.sudo.slice(0, 20).map(s => ({ user: str(s?.user, 64), as: str(s?.as, 64) ?? 'root' })).filter(s => s.user && USER_RE.test(s.user) && USER_RE.test(s.as));
  return out;
}

// --- ASN: офлайн-база ip2asn (https://iptoasn.com, ip2asn-v4.tsv), без запросов наружу ---
const ipv4 = ip => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
export function loadAsnDb(file) {
  if (!file) return null;
  const rows = [];
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const [start, end, asn, country, desc] = line.split('\t');
    if (isIP(start) !== 4 || isIP(end) !== 4 || !(Number(asn) > 0)) continue;
    rows.push([ipv4(start), ipv4(end), Number(asn), str(country, 2), str(desc, 64)]);
  }
  rows.sort((a, b) => a[0] - b[0]);
  return rows;
}
export function lookupAsn(db, ip) {
  if (!db || isIP(ip) !== 4) return null;
  const n = ipv4(ip); let lo = 0, hi = db.length - 1;
  while (lo <= hi) { const mid = (lo + hi) >> 1, r = db[mid]; if (n < r[0]) hi = mid - 1; else if (n > r[1]) lo = mid + 1; else return { asn: r[2], country: r[3], name: r[4] }; }
  return null;
}
export function networkKey(ip, asnDb) {
  const asn = lookupAsn(asnDb, ip);
  if (asn) return { key: `AS${asn.asn}`, label: `AS${asn.asn} ${asn.name ?? ''} ${asn.country ?? ''}`.trim() };
  if (isIP(ip) === 4) { const p = ip.split('.'); return { key: `${p[0]}.${p[1]}.${p[2]}.0/24`, label: `${p[0]}.${p[1]}.${p[2]}.0/24` }; }
  if (isIP(ip) === 6) { const full = ip.split('::')[0].split(':').slice(0, 3).join(':'); return { key: `${full}::/48`, label: `${full}::/48` }; }
  return { key: 'local', label: 'локальный вход' };
}

// Тихие часы "HH-HH" в часовом поясе LOGIN_TZ, например "00-07"
export function parseQuiet(spec) {
  const m = /^(\d{1,2})-(\d{1,2})$/.exec(String(spec ?? '').trim());
  if (!m || +m[1] > 23 || +m[2] > 24 || m[1] === m[2]) return null;
  return [Number(m[1]), Number(m[2])];
}
function inQuiet(quiet, tz, now) {
  if (!quiet) return false;
  const h = Number(new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', hourCycle: 'h23' }).format(now));
  return quiet[0] < quiet[1] ? h >= quiet[0] && h < quiet[1] : h >= quiet[0] || h < quiet[1];
}

export class LoginAnomalies {
  constructor(store, { asnDb = null, quiet = null, timezone = 'UTC', learnDays = 7 } = {}) {
    this.store = store; this.asnDb = asnDb; this.quiet = quiet; this.timezone = timezone; this.learnMs = learnDays * 86400000;
    try { new Intl.DateTimeFormat('en-US', { timeZone: timezone }); } catch { throw Error('LOGIN_TZ: неизвестный часовой пояс.'); }
  }
  profiles() { return this.store.setting('login_profiles', {}); }
  list() { return this.store.setting('login_anomalies', []); }

  // Общая логика: subject — 'monitor:<id>' или 'hub'. Возвращает найденные аномалии.
  observe(subject, events, now = Date.now()) {
    if (!events.logins?.length && !events.sudo?.length) return [];
    const all = this.profiles();
    const p = all[subject] ?? { since: now, users: {}, sudo: [] };
    const learning = now - p.since < this.learnMs, found = [];
    for (const l of events.logins ?? []) {
      const net = l.ip ? networkKey(l.ip, this.asnDb) : { key: 'local', label: 'локальный вход' };
      const known = p.users[l.user] ?? [];
      if (!learning && !known.includes(net.key)) found.push({ kind: known.length ? 'new_network' : 'new_user', text: `${known.length ? 'Вход' : 'Первый вход'} ${l.user} с новой сети ${net.label}${l.ip ? ` (${l.ip})` : ''}` });
      if (!learning && inQuiet(this.quiet, this.timezone, now)) found.push({ kind: 'quiet_hours', text: `Вход ${l.user} в тихие часы${l.ip ? ` с ${l.ip}` : ''}` });
      if (!known.includes(net.key)) p.users[l.user] = [...known, net.key].slice(-20);
    }
    for (const s of events.sudo ?? []) {
      if (!learning && !p.sudo.includes(s.user)) found.push({ kind: 'new_sudo', text: `sudo от ${s.user} (→ ${s.as}): раньше этот пользователь sudo не использовал` });
      if (!p.sudo.includes(s.user)) p.sudo = [...p.sudo, s.user].slice(-50);
    }
    if (Object.keys(p.users).length > 200) p.users = Object.fromEntries(Object.entries(p.users).slice(-200));
    all[subject] = p; this.store.setSetting('login_profiles', all);
    const unique = [...new Map(found.map(f => [f.text, f])).values()];
    if (unique.length) this.store.setSetting('login_anomalies', [...unique.map(f => ({ ...f, subject, at: now })), ...this.list()].slice(0, 200));
    return unique;
  }
  // Алерт — отдельным событием в очередь уведомлений, без инцидента: вход уже случился,
  // «восстановления» у него нет, а статус хоста от этого не должен мигать.
  notify(m, found, channels, now = Date.now()) {
    if (!found.length || !Array.isArray(channels) || !channels.length) return;
    this.store.enqueue(m, { id: randomUUID(), type: 'degraded', started_at: now }, `Подозрительный вход: ${found.map(f => f.text).join('; ')}`.slice(0, 1000), now, channels);
  }
  host(m, metrics, channels, now = Date.now()) {
    const found = this.observe(`monitor:${m.id}`, { logins: metrics.security?.logins, sudo: metrics.security?.sudo }, now);
    this.notify(m, found, channels, now); return found;
  }
  hub(ip, label, channels, now = Date.now()) {
    const found = this.observe('hub', { logins: [{ user: str(label, 64) || 'panel', ip: isIP(ip ?? '') ? ip : null }] }, now);
    this.notify({ id: 'hub', name: 'Панель StackWatch', environment: 'prod' }, found, channels, now); return found;
  }
}
