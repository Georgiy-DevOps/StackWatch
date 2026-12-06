import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { performance } from 'node:perf_hooks';
import { randomBytes } from 'node:crypto';
import { validateMaintenance } from './maintenance.mjs';
import { queryInfo, queryPlayers } from './a2s.mjs';
import { tickrate, validateGame } from './gametelemetry.mjs';

export const alarmDefaults = { recovery_threshold: 2, warning_after_seconds: 60, repeat_minutes: 30, maintenance: { mode: 'off' } };

export class InputError extends Error { constructor(message, status = 400) { super(message); this.status = status; } }
function integer(value, fallback, min, max, label) {
  const n = value === undefined || value === '' ? fallback : Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new InputError(`${label}: от ${min} до ${max}.`);
  return n;
}
const baselineOf = b => b && typeof b === 'object' && Array.isArray(b.ports) && Array.isArray(b.admins)
  ? { ports: b.ports.filter(p => Number.isInteger(p) && p > 0 && p < 65536).slice(0, 128), admins: b.admins.filter(a => typeof a === 'string' && a.length <= 128).slice(0, 64), at: Number.isSafeInteger(b.at) ? b.at : null }
  : null;
function dependsOn(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !/^[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/.test(value)) throw new InputError('Зависимость: выберите сервер из списка.');
  return value;
}

export function validateMonitor(input, previous = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new InputError('Нужен объект с параметрами сервера.');
  const v = { ...previous, ...input };
  const name = String(v.name ?? '').trim();
  if (!name || name.length > 80) throw new InputError('Название: от 1 до 80 символов.');
  const environment = v.environment ?? 'prod';
  if (!['prod', 'staging', 'dev'].includes(environment)) throw new InputError('Выберите окружение.');
  const kind = v.kind ?? 'http';
  if (!['http', 'tcp', 'agent', 'push', 'game'].includes(kind)) throw new InputError('Неизвестный тип проверки.');
  let target = String(v.target ?? '').trim();
  if (kind === 'push') {
    // Push-агент сам приходит к серверу: адрес не нужен, поле — только подпись хоста в списке
    if (target.length > 253 || /[\u0000-\u001f]/.test(target)) throw new InputError('Описание хоста: до 253 символов.');
  } else if (!target || target.length > 2048) throw new InputError('Укажите адрес сервера.');
  if (kind === 'push') { /* адрес не проверяем */ } else if (kind === 'tcp' || kind === 'game') {
    target = target.replace(/^\[|\]$/g, '');
    if (!net.isIP(target) && !/^(?=.{1,253}$)[a-z\d](?:[a-z\d.-]*[a-z\d])?$/i.test(target)) throw new InputError(kind === 'game' ? 'Для игрового сервера укажите IP или домен без протокола.' : 'Для TCP укажите IP или домен без протокола.');
  } else {
    let u; try { u = new URL(target); } catch { throw new InputError('Укажите полный адрес, например https://example.com/health.'); }
    if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.hash) throw new InputError('Разрешён HTTP(S) без логина, пароля и # в адресе.');
    target = u.href;
  }
  const agent_token = String(input.agent_token === undefined || input.agent_token === '' ? previous.agent_token ?? '' : input.agent_token);
  if (agent_token.length > 512 || /[\r\n]/.test(agent_token)) throw new InputError('Некорректный токен агента.');
  if (kind === 'agent' && !agent_token) throw new InputError('Укажите токен агента.');
  // Ключ push-агента генерирует только сервер: 32 случайных байта, пользователь его не придумывает.
  // Сменить ключ можно отдельным действием (rotate), а не через форму.
  const push_key = kind === 'push' ? (/^[a-f\d]{64}$/.test(previous.push_key ?? '') ? previous.push_key : randomBytes(32).toString('hex')) : '';
  return {
    name, environment, kind, target,
    port: kind === 'tcp' ? integer(v.port, 22, 1, 65535, 'Порт') : kind === 'game' ? integer(v.port, 27015, 1, 65535, 'Порт запросов (query port)') : null,
    // Тикрейт и проверка входа (lib/gametelemetry.mjs); пароль RCON здесь не хранится, только имя env
    game: kind === 'game' ? validateGame(input.game === undefined ? previous.game : input.game) : null,
    interval_seconds: integer(v.interval_seconds, 30, 10, 3600, 'Интервал в секундах'),
    timeout_ms: integer(v.timeout_ms, 5000, 500, 30000, 'Таймаут в мс'),
    failure_threshold: integer(v.failure_threshold, 2, 1, 10, 'Ошибок до тревоги'),
    recovery_threshold: integer(v.recovery_threshold, 2, 1, 10, 'Успехов для восстановления'),
    warning_after_seconds: integer(v.warning_after_seconds, 60, 0, 3600, 'Длительность предупреждения, с'),
    repeat_minutes: integer(v.repeat_minutes, 30, 0, 1440, 'Напоминание, минуты'),
    maintenance: validateMaintenance(v.maintenance),
    latency_warn_ms: integer(v.latency_warn_ms, 800, 50, 30000, 'Порог задержки в мс'),
    expected_status: integer(v.expected_status, 200, 100, 599, 'Ожидаемый HTTP-код'),
    cpu_warn: integer(v.cpu_warn, 90, 1, 100, 'Порог CPU'),
    ram_warn: integer(v.ram_warn, 90, 1, 100, 'Порог памяти'),
    disk_warn: integer(v.disk_warn, 90, 1, 100, 'Порог диска'),
    agent_token: kind === 'agent' ? agent_token : '',
    push_key,
    // Эталон задаёт только сервер (первый пакет или кнопка «Принять как норму»); из формы не принимается
    security_baseline: kind === 'push' ? baselineOf(previous.security_baseline) : null,
    // Зависимость для корреляции инцидентов (например, игровой сервер → push-агент его хоста).
    // Здесь только формат; существование и отсутствие циклов проверяет Store.checkDependency.
    depends_on: dependsOn(v.depends_on),
    enabled: v.enabled === undefined ? true : Boolean(v.enabled)
  };
}

const errorMessage = e => ({ ECONNREFUSED: 'Соединение отклонено', ENOTFOUND: 'Домен не найден', EAI_AGAIN: 'Ошибка DNS', ETIMEDOUT: 'Время ожидания истекло', ECONNRESET: 'Соединение сброшено', CERT_HAS_EXPIRED: 'TLS-сертификат истёк', DEPTH_ZERO_SELF_SIGNED_CERT: 'Недоверенный TLS-сертификат', ERR_TLS_CERT_ALTNAME_INVALID: 'TLS-сертификат не соответствует домену' }[e.code] ?? `Ошибка подключения (${e.code || 'NETWORK'})`);

export function probe(m) {
  return new Promise(resolve => {
    const start = performance.now();
    let settled = false, request;
    const finish = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ latency: Math.round(performance.now() - start), metrics: null, tls_days: null, ...result });
      request?.destroy();
    };
    // Wall-clock deadline includes DNS, handshake, headers and the complete agent body.
    const timer = setTimeout(() => finish({ healthy: false, status: 'down', detail: `Нет ответа за ${m.timeout_ms / 1000} с` }), m.timeout_ms);
    if (m.kind === 'game') {
      // A2S_INFO по UDP: «жив» = ответил на запрос; полный сервер или высокий пинг — предупреждение
      queryInfo(m.target, m.port, m.timeout_ms).then(async info => {
        const ms = performance.now() - start, warnings = [];
        if (ms > m.latency_warn_ms) warnings.push('Высокий пинг');
        if (info.max_players > 0 && info.players >= info.max_players) warnings.push('Сервер заполнен');
        // Глубже A2S_INFO: тикрейт и проверка входа — в оставшееся от таймаута время, параллельно
        const left = Math.round(Math.max(300, m.timeout_ms - ms - 100)), g = m.game ?? {};
        const [tick, join] = await Promise.all([
          g.tick_source && g.tick_source !== 'off' ? tickrate(m, left) : {},
          g.join_check ? queryPlayers(m.target, m.port, left).then(r => ({ ok: true, ms: Math.round(performance.now() - start) }), e => ({ ok: false, error: String(e.message).slice(0, 80) })) : null
        ]);
        if (typeof tick.tickrate === 'number') { info.tickrate = tick.tickrate; if (g.tick_warn && tick.tickrate < g.tick_warn) warnings.push(`Тикрейт ${tick.tickrate} < ${g.tick_warn}`); }
        if (tick.error) warnings.push(`Тикрейт недоступен: ${tick.error}`);
        if (join) {
          info.join = { ok: join.ok && !(info.password && !g.expect_password) && !(info.max_players > 0 && info.players >= info.max_players), ms: join.ms ?? null };
          if (!join.ok) warnings.push('Не отвечает на запрос игроков: вход, вероятно, невозможен');
          if (info.password && !g.expect_password) warnings.push('Сервер закрыт паролем');
        }
        finish({ healthy: true, status: warnings.length ? 'degraded' : 'up', detail: `${info.players}/${info.max_players} · ${info.map}${typeof info.tickrate === 'number' ? ` · ${info.tickrate} tick` : ''}${warnings.length ? ` · ${warnings.join(' · ')}` : ''}`, metrics: { game: info } });
      }, e => finish({ healthy: false, status: 'down', detail: e.code ? errorMessage(e) : String(e.message).slice(0, 120) }));
      return;
    }
    if (m.kind === 'tcp') {
      request = net.createConnection({ host: m.target, port: m.port });
      request.once('connect', () => finish({ healthy: true, status: performance.now() - start > m.latency_warn_ms ? 'degraded' : 'up', detail: `TCP ${m.port} доступен` }));
      request.once('error', e => finish({ healthy: false, status: 'down', detail: errorMessage(e) }));
      return;
    }
    try {
      const u = new URL(m.target);
      request = (u.protocol === 'https:' ? https : http).get(u, {
        agent: false, maxHeaderSize: 16384,
        headers: { 'User-Agent': 'StackWatch/2.0', Accept: m.kind === 'agent' ? 'application/json' : '*/*', ...(m.kind === 'agent' ? { Authorization: `Bearer ${m.agent_token}` } : {}) }
      }, res => {
        let tlsDays = null;
        if (res.socket.encrypted) {
          const expiry = Date.parse(res.socket.getPeerCertificate()?.valid_to);
          if (Number.isFinite(expiry)) tlsDays = Math.floor((expiry - Date.now()) / 86400000);
        }
        if (res.statusCode !== m.expected_status) {
          finish({ healthy: false, status: 'down', detail: `HTTP ${res.statusCode}, ожидается ${m.expected_status}`, tls_days: tlsDays });
          return;
        }
        const complete = metrics => {
          const warnings = [];
          if (performance.now() - start > m.latency_warn_ms) warnings.push('Высокая задержка');
          if (tlsDays !== null && tlsDays < 14) warnings.push(`TLS истекает через ${tlsDays} дн.`);
          if (metrics) for (const [key, label] of [['cpu', 'CPU'], ['ram', 'Память'], ['disk', 'Диск']]) {
            if (metrics[key] >= m[`${key}_warn`]) warnings.push(`${label}: ${metrics[key]}%`);
          }
          finish({ healthy: true, status: warnings.length ? 'degraded' : 'up', detail: warnings.join(' · ') || `HTTP ${res.statusCode} · OK`, metrics, tls_days: tlsDays });
        };
        if (m.kind !== 'agent') { complete(null); return; }
        let bytes = 0;
        const chunks = [];
        res.on('data', chunk => {
          bytes += chunk.length;
          if (bytes > 65536) { finish({ healthy: false, status: 'down', detail: 'Слишком большой ответ агента' }); return; }
          chunks.push(chunk);
        });
        res.on('error', e => finish({ healthy: false, status: 'down', detail: errorMessage(e) }));
        res.on('aborted', () => finish({ healthy: false, status: 'down', detail: 'Ответ агента прерван' }));
        res.on('end', () => {
          try {
            const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            const metrics = {};
            for (const k of ['cpu', 'ram', 'disk']) {
              if (typeof data[k] !== 'number' || !Number.isFinite(data[k]) || data[k] < 0 || data[k] > 100) throw Error('metrics');
              metrics[k] = Math.round(data[k] * 10) / 10;
            }
            complete(metrics);
          } catch { finish({ healthy: false, status: 'down', detail: 'Некорректные метрики агента' }); }
        });
      });
      request.once('error', e => finish({ healthy: false, status: 'down', detail: errorMessage(e) }));
    } catch { finish({ healthy: false, status: 'down', detail: 'Не удалось выполнить проверку' }); }
  });
}
