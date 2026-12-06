import { InputError } from './probe.mjs';

export function validateMaintenance(input) {
  if (input == null || input.mode === 'off') return { mode: 'off' };
  if (input.mode === 'once') {
    if (typeof input.start_at !== 'number' || typeof input.end_at !== 'number') throw new InputError('Укажите начало и конец техработ.');
    const start_at = Number(input.start_at), end_at = Number(input.end_at);
    if (![start_at, end_at].every(Number.isSafeInteger) || start_at < 0 || end_at <= start_at || end_at - start_at > 31 * 86400000) throw new InputError('Техработы: задайте начало и конец, длительность до 31 дня.');
    return { mode: 'once', start_at, end_at };
  }
  if (input.mode !== 'weekly') throw new InputError('Неизвестное расписание техработ.');
  const days = [...new Set(input.days ?? [])];
  const timePattern = /^([01]\d|2[0-3]):[0-5]\d$/;
  if (!days.length || days.some(d => !Number.isInteger(d) || d < 0 || d > 6) || !timePattern.test(input.start_time) || !timePattern.test(input.end_time) || input.start_time === input.end_time) throw new InputError('Техработы: выберите дни недели и разное время начала и конца.');
  const timezone = String(input.timezone ?? 'UTC');
  try { new Intl.DateTimeFormat('en-US', { timeZone: timezone }).format(); } catch { throw new InputError('Некорректный часовой пояс.'); }
  return { mode: 'weekly', days, start_time: input.start_time, end_time: input.end_time, timezone };
}

// --- Глобальные окна обслуживания: одно окно на весь парк, окружение или выбранные хосты ---
// Плановый ребут ночью не должен будить дежурного. Окно ведёт себя так же, как окно хоста:
// инциденты закрываются с closure='maintenance', уведомления отменяются, проверки — «техработы».
const ENVS = /^[a-z0-9_-]{1,32}$/;
let globalWindows = [];
export function validateGlobalWindows(input) {
  if (!Array.isArray(input) || input.length > 50) throw new InputError('Окна обслуживания: список до 50 окон.');
  return input.map((w, i) => {
    const name = typeof w?.name === 'string' ? w.name.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 64) : '';
    if (!name) throw new InputError(`Окно ${i + 1}: укажите название.`);
    const environments = w.environments == null ? null : [...new Set(w.environments)].slice(0, 16);
    if (environments && environments.some(e => typeof e !== 'string' || !ENVS.test(e))) throw new InputError(`Окно «${name}»: окружения — латиница, цифры, _ и -.`);
    const monitor_ids = w.monitor_ids == null ? null : [...new Set(w.monitor_ids)].slice(0, 500);
    if (monitor_ids && monitor_ids.some(id => typeof id !== 'string' || !/^[a-f\d-]{36}$/.test(id))) throw new InputError(`Окно «${name}»: некорректный id хоста.`);
    const window = validateMaintenance(w.window);
    if (window.mode === 'off') throw new InputError(`Окно «${name}»: задайте расписание.`);
    return { name, environments, monitor_ids, window };
  });
}
export function setGlobalWindows(list) { globalWindows = Array.isArray(list) ? list : []; }
export function globalWindowFor(m, now = Date.now()) {
  return globalWindows.find(g => (!g.environments || g.environments.includes(m.environment)) && (!g.monitor_ids || g.monitor_ids.includes(m.id)) && windowActive(g.window, now)) ?? null;
}

const formatters = new Map();
export function inMaintenance(m, now = Date.now()) {
  return windowActive(m.maintenance, now) || Boolean(globalWindows.length && globalWindowFor(m, now));
}
function windowActive(w, now) {
  if (!w || w.mode === 'off') return false;
  if (w.mode === 'once') return now >= w.start_at && now < w.end_at;
  if (!formatters.has(w.timezone)) formatters.set(w.timezone, new Intl.DateTimeFormat('en-US', { timeZone: w.timezone, weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }));
  const p = Object.fromEntries(formatters.get(w.timezone).formatToParts(now).map(p => [p.type, p.value]));
  const day = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(p.weekday), time = `${p.hour}:${p.minute}`;
  if (w.start_time < w.end_time) return w.days.includes(day) && time >= w.start_time && time < w.end_time;
  // Overnight windows belong to their starting day, including the Sunday/Monday boundary.
  return (w.days.includes(day) && time >= w.start_time) || (w.days.includes((day + 6) % 7) && time < w.end_time);
}
