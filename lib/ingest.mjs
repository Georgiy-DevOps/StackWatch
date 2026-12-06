// Приём метрик от push-агентов.
//
// Модель безопасности (как подписанные пакеты в сетевом коде игры):
//  - у каждого хоста свой ключ (32 байта), общего секрета на все хосты нет;
//  - тело подписывается HMAC-SHA256 вместе с id проверки и временем отправки;
//  - окно времени ±60 с и строго растущий timestamp защищают от повтора (replay);
//  - агент ничего не принимает и не выполняет: канал односторонний, это не C2.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { InputError } from './probe.mjs';
import { fimDiff, fimWarnings, sanitizeFim, sanitizePackages } from './hids.mjs';
import { sanitizeLogins } from './anomaly.mjs';
import { sanitizeRunbooks } from './runbooks.mjs';
import { sanitizeLogs } from './logs.mjs';
import { sanitizeInventory } from './inventory.mjs';

// 256 КБ: раз в несколько часов агент присылает список пакетов (до 5000) для сверки с CVE
export const INGEST_MAX_BYTES = 262144;
export const INGEST_SKEW_MS = 60000;
export const INGEST_MIN_GAP_MS = 5000;

export const newPushKey = () => randomBytes(32).toString('hex');
const sha256 = data => createHash('sha256').update(data).digest('hex');

// Строка, которую подписывает агент. Версия в начале — чтобы схему можно было сменить без путаницы.
export function signingString(monitorId, timestamp, rawBody) {
  return `v1:${monitorId}:${timestamp}:${sha256(rawBody)}`;
}
export function sign(key, monitorId, timestamp, rawBody) {
  return createHmac('sha256', key).update(signingString(monitorId, timestamp, rawBody)).digest('hex');
}

// Проверка подписи и свежести. lastPushTs — timestamp последнего принятого пакета.
export function verify({ key, monitorId, timestamp, signature, rawBody, lastPushTs = 0, now = Date.now() }) {
  if (!/^\d{13}$/.test(String(timestamp ?? ''))) throw new InputError('Нет корректной метки времени.', 401);
  if (!/^[a-f\d]{64}$/.test(String(signature ?? ''))) throw new InputError('Нет подписи.', 401);
  const ts = Number(timestamp);
  if (Math.abs(now - ts) > INGEST_SKEW_MS) throw new InputError('Метка времени вне окна ±60 с. Проверьте часы (NTP).', 401);
  const expected = Buffer.from(sign(key, monitorId, timestamp, rawBody), 'hex');
  // timingSafeEqual: не даём подбирать подпись по времени ответа
  if (!timingSafeEqual(expected, Buffer.from(signature, 'hex'))) throw new InputError('Неверная подпись.', 401);
  // Проверяем повтор ПОСЛЕ подписи, чтобы чужие запросы не влияли на состояние
  if (ts <= lastPushTs) throw new InputError('Повтор пакета отклонён.', 409);
  if (ts - lastPushTs < INGEST_MIN_GAP_MS) throw new InputError('Слишком частая отправка.', 429);
  return ts;
}

// --- Санитизация: всё, что пришло от агента, — недоверенный ввод ---
// Плюс bidi-override и невидимые символы: иначе агент может подделать отображение имени службы/хоста (trojan source)
const str = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max) : null;
const pct = v => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 100 ? Math.round(v * 10) / 10 : null;
const num = (v, max) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max ? Math.round(v * 100) / 100 : null;

export function sanitizeMetrics(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new InputError('Ожидается объект метрик.');
  const out = {};
  for (const k of ['cpu', 'ram', 'disk']) {
    out[k] = pct(data[k]);
    if (out[k] === null) throw new InputError(`Поле ${k}: число от 0 до 100.`);
  }
  out.hostname = str(data.hostname, 253);
  out.platform = ['linux', 'win32', 'darwin', 'freebsd'].includes(data.platform) ? data.platform : 'unknown';
  out.os = str(data.os, 128);
  out.agent_version = str(data.agent_version, 32);
  out.uptime_seconds = Number.isInteger(data.uptime_seconds) && data.uptime_seconds >= 0 ? data.uptime_seconds : null;
  if (Array.isArray(data.load) && data.load.length === 3) {
    const load = data.load.map(v => num(v, 10000));
    out.load = load.includes(null) ? null : load;
  }
  if (Array.isArray(data.disks)) {
    out.disks = data.disks.slice(0, 32).map(d => ({ mount: str(d?.mount, 128), used: pct(d?.used), total_gb: num(d?.total_gb, 1e6) }))
      .filter(d => d.mount && d.used !== null);
  }
  if (Array.isArray(data.services)) {
    out.services = data.services.slice(0, 64).map(s => ({ name: str(s?.name, 128), status: str(s?.status, 32) })).filter(s => s.name && s.status);
  }
  // Журнал хоста (warning и выше), повторная маскировка секретов — lib/logs.mjs
  const logs = sanitizeLogs(data.logs);
  if (logs) out.logs = logs;
  if (Array.isArray(data.failed_units)) out.failed_units = data.failed_units.slice(0, 64).map(u => str(u, 256)).filter(Boolean);
  // Объявленные хостом runbooks и итоги выполнения (lib/runbooks.mjs)
  Object.assign(out, sanitizeRunbooks(data));
  if (typeof data.pending_reboot === 'boolean') out.pending_reboot = data.pending_reboot;
  if (Number.isInteger(data.event_errors) && data.event_errors >= 0) out.event_errors = Math.min(data.event_errors, 1e6);
  const gate = sanitizeGate(data.gate);
  if (gate) out.gate = gate;
  // Снимок процессов от агента (lib/perfsnapshot.mjs)
  const top = sanitizeTop(data.top);
  if (top) out.top = top;
  const security = sanitizeSecurity(data.security);
  // Успешные входы и sudo для детекта аномалий (lib/anomaly.mjs)
  if (security) Object.assign(security, sanitizeLogins(data.security));
  if (security) out.security = security;
  const fim = sanitizeFim(data.fim);
  if (fim) out.fim = fim;
  if (Number.isInteger(data.security_updates) && data.security_updates >= 0) out.security_updates = Math.min(data.security_updates, 1e5);
  // Пакеты не идут в историю проверок: сервер забирает их отдельно (lib/hids.mjs CveScanner)
  const packages = sanitizePackages(data.packages);
  if (packages) out.packages = packages;
  // Инвентарь хоста («конфиг сервера») тоже мимо истории: хранится отдельно (lib/inventory.mjs)
  const inventory = sanitizeInventory(data.inventory);
  if (inventory) out.inventory = inventory;
  return out;
}

export function sanitizeTop(list) {
  if (!Array.isArray(list)) return null;
  const name = v => str(v, 32)?.replace(/[^\w.:@+\-\/ ]/g, '') || null;
  const out = list.slice(0, 10).map(p => ({ pid: Number.isInteger(p?.pid) && p.pid > 0 ? p.pid : null, name: name(p?.name), cpu: num(p?.cpu, 100000), rss_mb: num(p?.rss_mb, 1e7), threads: Number.isInteger(p?.threads) && p.threads >= 0 ? Math.min(p.threads, 1e6) : null,
    ...(Array.isArray(p?.top_threads) ? { top_threads: p.top_threads.slice(0, 5).map(t => ({ name: name(t?.name), cpu: num(t?.cpu, 100000) })).filter(t => t.name && t.cpu !== null) } : {}) }))
    .filter(p => p.name && p.cpu !== null);
  return out.length ? out : null;
}

// Данные для Gate: отпечаток SSH-ключа хоста и где слушает RDP. Отпечаток — только подсказка
// для диалога TOFU в Gate, закрепляет ключ всегда человек.
export function sanitizeGate(g) {
  if (!g || typeof g !== 'object' || Array.isArray(g)) return null;
  const out = {
    ssh_fingerprint: typeof g.ssh_fingerprint === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/.test(g.ssh_fingerprint) ? g.ssh_fingerprint : null,
    rdp: ['none', 'loopback', 'public'].includes(g.rdp) ? g.rdp : null
  };
  return out.ssh_fingerprint || out.rdp ? out : null;
}

// Security-телеметрия агента (HIDS-lite). Агент — недоверенный источник: только whitelist полей,
// IP проверяются через net.isIP, списки ограничены, строки обрезаны и без управляющих символов.
const count = v => Number.isInteger(v) && v >= 0 ? Math.min(v, 1e6) : null;
export const ports = list => Array.isArray(list) ? [...new Set(list.filter(p => Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => a - b).slice(0, 128) : null;
export const names = list => Array.isArray(list) ? [...new Set(list.map(v => str(v, 128)).filter(Boolean))].sort().slice(0, 64) : null;
export function sanitizeSecurity(sec) {
  if (!sec || typeof sec !== 'object' || Array.isArray(sec)) return null;
  const out = {
    auth_failed: count(sec.auth_failed),
    rdp_failed: count(sec.rdp_failed),
    failed_ips: Array.isArray(sec.failed_ips) ? [...new Set(sec.failed_ips.filter(ip => typeof ip === 'string' && ip.length <= 45 && isIP(ip)))].slice(0, 10) : null,
    listen_ports: ports(sec.listen_ports),
    admins: names(sec.admins),
    firewall: ['active', 'inactive'].includes(sec.firewall) ? sec.firewall : 'unknown',
    defender: ['on', 'off'].includes(sec.defender) ? sec.defender : 'unknown'
  };
  return Object.values(out).some(v => v !== null && v !== 'unknown') ? out : null;
}
// Сравнение с эталоном («нормой»), который хранит сервер. Тревожат только новые порты и новые админы:
// закрытый порт или удалённый админ — не эскалация.
export function securityDiff(sec, baseline) {
  if (!sec || !baseline) return { new_ports: [], new_admins: [] };
  const known = new Set(baseline.ports ?? []), admins = new Set(baseline.admins ?? []);
  return { new_ports: (sec.listen_ports ?? []).filter(p => !known.has(p)), new_admins: (sec.admins ?? []).filter(a => !admins.has(a)) };
}

const RUNNING = new Set(['running', 'active']);

// Превращаем метрики в результат проверки — тот же формат, что у probe(), чтобы инциденты,
// уведомления и графики работали без изменений.
export function resultFromMetrics(m, metrics) {
  const warnings = [];
  for (const [key, label] of [['cpu', 'CPU'], ['ram', 'Память'], ['disk', 'Диск']]) {
    if (metrics[key] >= m[`${key}_warn`]) warnings.push(`${label}: ${metrics[key]}%`);
  }
  const down = (metrics.services ?? []).filter(s => !RUNNING.has(s.status.toLowerCase())).map(s => s.name);
  if (down.length) warnings.push(`Службы не работают: ${down.slice(0, 5).join(', ')}${down.length > 5 ? '…' : ''}`);
  if (metrics.failed_units?.length) warnings.push(`Упавшие юниты: ${metrics.failed_units.slice(0, 5).join(', ')}${metrics.failed_units.length > 5 ? '…' : ''}`);
  if (metrics.pending_reboot) warnings.push('Ждёт перезагрузки');
  if (metrics.event_errors) warnings.push(`Критичных событий: ${metrics.event_errors}`);
  if (metrics.security) {
    const diff = securityDiff(metrics.security, m.security_baseline);
    metrics.security = { ...metrics.security, ...diff };
    if (diff.new_ports.length) warnings.push(`Новые открытые порты: ${diff.new_ports.slice(0, 8).join(', ')}`);
    if (diff.new_admins.length) warnings.push(`Новые администраторы: ${diff.new_admins.slice(0, 5).join(', ')}`);
    if (metrics.security.firewall === 'inactive') warnings.push('Файрвол выключен');
    if (metrics.security.defender === 'off') warnings.push('Defender: защита в реальном времени выключена');
  }
  // Контроль целостности: отличия от эталона файлов (эталон — на сервере)
  if (metrics.fim) {
    const diff = fimDiff(metrics.fim, m.security_baseline?.files);
    metrics.fim = { source: metrics.fim.source, files: metrics.fim.entries.length, gaps: metrics.fim.gaps, ...diff };
    warnings.push(...fimWarnings(diff));
  }
  // xrdp на Linux должен слушать только 127.0.0.1 (Gate ходит через SSH-туннель)
  if (metrics.gate?.rdp === 'public' && metrics.platform === 'linux') warnings.push('RDP (3389) открыт наружу — привяжите xrdp к 127.0.0.1');
  return { healthy: true, status: warnings.length ? 'degraded' : 'up', latency: 0, detail: warnings.join(' · ') || 'Агент на связи · OK', metrics, tls_days: null };
}

// Результат, когда агент замолчал: для push-проверки это и есть «хост недоступен».
export function silenceResult(silentMs) {
  return { healthy: false, status: 'down', latency: 0, detail: `Агент не присылает данные ${Math.round(silentMs / 1000)} с`, metrics: null, tls_days: null };
}
