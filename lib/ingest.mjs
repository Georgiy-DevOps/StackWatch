// Приём метрик от push-агентов.
//
// Модель безопасности (как подписанные пакеты в сетевом коде игры):
//  - у каждого хоста свой ключ (32 байта), общего секрета на все хосты нет;
//  - тело подписывается HMAC-SHA256 вместе с id проверки и временем отправки;
//  - окно времени ±60 с и строго растущий timestamp защищают от повтора (replay);
//  - агент ничего не принимает и не выполняет: канал односторонний, это не C2.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { InputError } from './probe.mjs';

export const INGEST_MAX_BYTES = 32768;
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
const str = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max) : null;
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
  if (Array.isArray(data.failed_units)) out.failed_units = data.failed_units.slice(0, 64).map(u => str(u, 256)).filter(Boolean);
  if (typeof data.pending_reboot === 'boolean') out.pending_reboot = data.pending_reboot;
  if (Number.isInteger(data.event_errors) && data.event_errors >= 0) out.event_errors = Math.min(data.event_errors, 1e6);
  return out;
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
  return { healthy: true, status: warnings.length ? 'degraded' : 'up', latency: 0, detail: warnings.join(' · ') || 'Агент на связи · OK', metrics, tls_days: null };
}

// Результат, когда агент замолчал: для push-проверки это и есть «хост недоступен».
export function silenceResult(silentMs) {
  return { healthy: false, status: 'down', latency: 0, detail: `Агент не присылает данные ${Math.round(silentMs / 1000)} с`, metrics: null, tls_days: null };
}
