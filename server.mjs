import http from 'node:http';
import { createHash, timingSafeEqual, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, chmodSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { isIPv6 } from 'node:net';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Store } from './lib/store.mjs';
import { Engine } from './lib/engine.mjs';
import { InputError, validateMonitor } from './lib/probe.mjs';
import { CveScanner, fimBaseline } from './lib/hids.mjs';
import { Inventory } from './lib/inventory.mjs';
import { NotificationSettings } from './lib/notifications.mjs';
import { Backups } from './lib/backups.mjs';
import { StatusPage } from './lib/statuspage.mjs';
import { inMaintenance, setGlobalWindows, validateGlobalWindows, globalWindowFor } from './lib/maintenance.mjs';
import { GateTokens, gateHosts } from './lib/gate.mjs';
import { TelegramBot, parseAllowedUsers } from './lib/telegram.mjs';
import { Mtls, normalizeFingerprint } from './lib/mtls.mjs';
import { HubMetrics, startHeartbeat } from './lib/hubmetrics.mjs';
import { LoginAnomalies, loadAsnDb, parseQuiet } from './lib/anomaly.mjs';
import { GameTelemetry, GAME_MAX_BYTES } from './lib/gamesdk.mjs';
import { PerfSnapshots } from './lib/perfsnapshot.mjs';
import { HostLogs } from './lib/logs.mjs';
import { INGEST_MAX_BYTES, newPushKey, resultFromMetrics, sanitizeMetrics, verify } from './lib/ingest.mjs';
import { AuditLog } from './lib/audit.mjs';
import { Runbooks } from './lib/runbooks.mjs';
import { AccessTokens, Sessions, can, limitFields, requiredRole, TOKEN_RE } from './lib/access.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const hash = text => createHash('sha256').update(text).digest();
const equal = (a, b) => timingSafeEqual(hash(a), hash(b));
function json(res, code, value) { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(value)); }
async function body(req) {
  if (!req.headers['content-type']?.startsWith('application/json')) throw new InputError('Требуется application/json.', 415);
  const chunks = []; let length = 0;
  for await (const chunk of req) { length += chunk.length; if (length > 16384) throw new InputError('Слишком большой запрос.', 413); chunks.push(chunk); }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new InputError('Некорректный JSON.'); }
}

// Сырое тело нужно для проверки HMAC: подпись считается от байтов, а не от разобранного JSON.
async function rawBody(req, limit) {
  const declared = Number(req.headers['content-length'] ?? 0);
  if (declared > limit) throw new InputError('Слишком большой запрос.', 413);
  const chunks = []; let length = 0;
  for await (const chunk of req) { length += chunk.length; if (length > limit) throw new InputError('Слишком большой запрос.', 413); chunks.push(chunk); }
  return Buffer.concat(chunks);
}

// Ключ для лимита попыток входа: IPv6-адрес сводим к префиксу /64, IPv4 (и v4-mapped) — как есть
export function loginLimitKey(ip) {
  const s = String(ip ?? '').toLowerCase();
  const v4 = /^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (v4) return v4[1];
  if (isIPv6(s)) {
    const [head, tail = ''] = s.split('::');
    const left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
    const full = s.includes('::') ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
    return `${full.slice(0, 4).map(h => h.replace(/^0+(?=.)/, '')).join(':')}::/64`;
  }
  return s;
}

export async function createApp(options = {}) {
  const host = options.host ?? process.env.HOST ?? '127.0.0.1';
  const port = Number(options.port ?? process.env.PORT ?? 4310);
  const accessKey = options.accessKey ?? process.env.ACCESS_KEY ?? '';
  const publicOrigin = options.publicOrigin ?? process.env.PUBLIC_ORIGIN ?? '';
  const isLocal = ['127.0.0.1', '::1', 'localhost'].includes(host);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw Error('PORT must be an integer from 0 to 65535.');
  if (!isLocal && (accessKey.length < 16 || !publicOrigin)) throw Error('For a network listener, set ACCESS_KEY (16+ characters) and PUBLIC_ORIGIN.');
  if (accessKey && accessKey.length < 16) throw Error('ACCESS_KEY must contain at least 16 characters.');
  if (publicOrigin) { const u = new URL(publicOrigin); if (!['http:', 'https:'].includes(u.protocol) || u.origin !== publicOrigin) throw Error('PUBLIC_ORIGIN must be an HTTP(S) origin without a trailing slash.'); }
  const webhook = options.webhook ?? process.env.ALERT_WEBHOOK_URL ?? '';
  if (webhook) { const u = new URL(webhook); if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw Error('ALERT_WEBHOOK_URL must be an HTTP(S) URL without embedded credentials.'); }
  const dataDir = options.dataDir ?? process.env.DATA_DIR ?? path.join(root, 'data');
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const database = path.join(dataDir, 'pulsewatch.sqlite');
  const store = new Store(database);
  try { chmodSync(database, 0o600); } catch { /* Windows ACLs govern access. */ }
  const retentionDays = Math.max(1, Math.min(90, Number(process.env.RETENTION_DAYS) || 7));
  const notifications = new NotificationSettings(store, dataDir, { token: options.telegramToken ?? process.env.TELEGRAM_BOT_TOKEN, chat_id: options.telegramChatId ?? process.env.TELEGRAM_CHAT_ID });
  let healthToken = options.healthToken ?? process.env.HEALTH_TOKEN ?? '';
  if (!healthToken) {
    try { healthToken = readFileSync(path.join(dataDir, 'health.key'), 'utf8').trim(); } catch (e) { if (e.code !== 'ENOENT') throw e; healthToken = randomBytes(32).toString('hex'); writeFileSync(path.join(dataDir, 'health.key'), healthToken, { flag: 'wx', mode: 0o600 }); }
  }
  if (healthToken.length < 24) throw Error('HEALTH_TOKEN must contain at least 24 characters.');
  const webhookToken = options.webhookToken ?? process.env.ALERT_WEBHOOK_TOKEN ?? '';
  // Корреляция: окно (с) и порог массового сбоя (число одновременных падений; 0 — выключить)
  const corrWindow = Number(options.correlationWindow ?? process.env.CORRELATION_WINDOW_SECONDS ?? 180), corrStorm = Number(options.correlationStorm ?? process.env.CORRELATION_STORM_MIN ?? 3);
  if (!Number.isInteger(corrWindow) || corrWindow < 0 || corrWindow > 3600) throw Error('CORRELATION_WINDOW_SECONDS must be an integer from 0 to 3600.');
  if (!Number.isInteger(corrStorm) || corrStorm < 0 || corrStorm > 100) throw Error('CORRELATION_STORM_MIN must be an integer from 0 to 100.');
  store.correlation = { ...store.correlation, windowMs: corrWindow * 1000, stormMin: corrStorm };
  // Прогноз диска: алерт, если том заполнится быстрее чем за N часов (0 — только показ в панели)
  const forecastAlertHours = Number(options.forecastAlertHours ?? process.env.FORECAST_ALERT_HOURS ?? 48);
  if (!Number.isInteger(forecastAlertHours) || forecastAlertHours < 0 || forecastAlertHours > 720) throw Error('FORECAST_ALERT_HOURS must be an integer from 0 to 720.');
  const backups = new Backups(store, dataDir, { recipients: options.backupRecipients ?? process.env.BACKUP_AGE_RECIPIENTS ?? '', directory: options.backupDir ?? process.env.BACKUP_DIR, hours: Math.max(1, Math.min(168, Number(process.env.BACKUP_HOURS) || 24)), keep: Math.max(1, Math.min(30, Number(process.env.BACKUP_KEEP) || 7)), runtimeConfig: { HOST: host, PORT: port, PUBLIC_ORIGIN: publicOrigin, ACCESS_KEY: accessKey, HEALTH_TOKEN: healthToken, ALERT_WEBHOOK_URL: webhook, ALERT_WEBHOOK_TOKEN: webhookToken, RETENTION_DAYS: retentionDays } });
  const gateTokens = new GateTokens(store);
  // Кнопки дежурного в Telegram. Токен бота — только из env/зашифрованных настроек, в логи не пишется.
  const bot = new TelegramBot(store, notifications, {
    allowedUsers: parseAllowedUsers(options.telegramAllowedUsers ?? process.env.TELEGRAM_ALLOWED_USER_IDS ?? ''),
    enabled: !['0', 'false', 'off'].includes(String(options.telegramActions ?? process.env.TELEGRAM_ACTIONS ?? '1').toLowerCase()),
    pauseMinutes: Number(options.telegramPauseMinutes ?? process.env.TELEGRAM_PAUSE_MINUTES ?? 60),
    ...(options.telegramFetch ? { fetchImpl: options.telegramFetch } : {})
  });
  const engine = new Engine(store, { webhook, webhookToken, retentionDays, notifications, backups: options.autoBackup === false ? null : backups, sender: options.notificationSender, bot, forecastAlertHours });
  // mTLS для агентов (lib/mtls.mjs): отдельный порт, по умолчанию выключен
  const mtls = options.mtls instanceof Mtls ? options.mtls : new Mtls(store, { mode: options.mtlsMode ?? process.env.MTLS_MODE ?? 'off', port: options.mtlsPort ?? process.env.MTLS_PORT, cert: options.mtlsCert ?? process.env.MTLS_CERT, key: options.mtlsKey ?? process.env.MTLS_KEY, ca: options.mtlsCa ?? process.env.MTLS_CA });
  // Метрики самого хаба (/metrics) и предупреждения для наблюдателя (lib/hubmetrics.mjs)
  const hubMetrics = new HubMetrics(store, database, { backups, dbWarnBytes: (Number(process.env.DB_WARN_MB) || 1024) * 1048576 });
  // Аномалии входа: новая сеть, тихие часы, новый sudo (lib/anomaly.mjs, docs/login-anomalies.md)
  const anomalies = new LoginAnomalies(store, { asnDb: loadAsnDb(options.asnDb ?? process.env.ASN_DB), quiet: parseQuiet(options.loginQuietHours ?? process.env.LOGIN_QUIET_HOURS), timezone: options.loginTimezone ?? process.env.LOGIN_TZ ?? 'UTC', learnDays: Number(options.loginLearnDays ?? process.env.LOGIN_LEARN_DAYS ?? 7) });
  // Игровая телеметрия от SDK Unity/Unreal (lib/gamesdk.mjs, docs/game-sdk.md)
  const game = new GameTelemetry(store, { crashAlert: Number(process.env.GAME_CRASH_ALERT ?? 20), waitAlertMs: Number(process.env.GAME_MM_WAIT_ALERT_S ?? 120) * 1000 });
  const snapshots = new PerfSnapshots(store);
  // Снимок процессов хоста при просадке тикрейта (lib/perfsnapshot.mjs)
  engine.onResult = (m, result) => { try { snapshots.onResult(m, result); } catch (e) { console.error('Snapshot:', e.message); } };
  // Глобальные окна обслуживания (lib/maintenance.mjs) живут в настройках и применяются ко всем проверкам
  setGlobalWindows(store.setting('maintenance_windows', []));
  // Журнал хостов с поиском (lib/logs.mjs)
  const hostLogs = new HostLogs(store);
  const startedAt = Date.now();
  // Исправность хаба: общая для /healthz и heartbeat
  const health = (now = Date.now()) => {
    const overdue = store.all().filter(m => m.enabled && !inMaintenance(m, now) && now - (store.state(m.id).last_checked ?? m.created_at) > Math.max(120000, m.interval_seconds * 4000 + m.timeout_ms)).length;
    return { ok: engine.running && now - (engine.lastTick ?? 0) < 15000 && !engine.lastError && overdue === 0, overdue };
  };
  let origin;
  const failures = new Map();
  // Публичная статус-страница. STATUS_HOST (например status.example.com) — отдельное имя, на котором
  // доступна ТОЛЬКО она: админка и API на этом имени отвечают 404 (изоляция на уровне маршрутизации).
  const statusPage = new StatusPage(store);
  const statusHost = String(options.statusHost ?? process.env.STATUS_HOST ?? '').toLowerCase();
  if (statusHost && !/^(?=.{1,253}(:\d{1,5})?$)[a-z\d](?:[a-z\d.-]*[a-z\d])?(:\d{1,5})?$/.test(statusHost)) throw Error('STATUS_HOST must be a hostname (optionally with :port), without scheme or path.');
  const statusAssets = new Map([
    ['/status', ['public/status/index.html', 'text/html; charset=utf-8']], ['/status/app.js', ['public/status/app.js', 'text/javascript; charset=utf-8']], ['/status/style.css', ['public/status/style.css', 'text/css; charset=utf-8']]
  ]);
  // TRUST_PROXY=1 только за своим обратным прокси (Caddy из compose.production.yaml):
  // иначе все клиенты видны с одного IP прокси, и чужие ошибки входа блокируют администратора.
  const trustProxy = ['1', 'true'].includes(String(options.trustProxy ?? process.env.TRUST_PROXY ?? '').toLowerCase());
  const clientIp = req => {
    // Caddy перезаписывает X-Forwarded-For адресом реального клиента; берём последний элемент,
    // который добавил наш прокси, а не подставленный клиентом первый.
    const forwarded = trustProxy ? String(req.headers['x-forwarded-for'] ?? '').split(',').map(v => v.trim()).filter(Boolean).at(-1) : '';
    return forwarded && forwarded.length <= 64 ? forwarded : req.socket.remoteAddress;
  };
  // Сессии хранятся на сервере (lib/access.mjs): выход, отзыв токена и перезапуск действительно
  // отзывают cookie. В памяти лежит только SHA-256 токена, сам токен знает лишь браузер.
  const accessTokens = new AccessTokens(store);
  // Неизменяемый журнал действий (lib/audit.mjs): хеш-цепочка + якоря вне базы
  const audit = new AuditLog(store, { anchorFile: options.auditAnchorFile ?? process.env.AUDIT_ANCHOR_FILE ?? '' });
  // Runbooks (lib/runbooks.mjs): итоги выполнения пишутся в тот же журнал аудита
  const runbooks = new Runbooks(store, audit);
  const sessionTtl = 43200000;
  const sessions = new Sessions({ ttl: sessionTtl, max: 1000 });
  const sessionCookie = req => req.headers.cookie?.split(';').map(v => v.trim()).find(v => v.startsWith('pw_session='))?.slice(11) ?? '';
  const sessionId = token => createHash('sha256').update(token).digest('hex');
  const bearerToken = req => /^Bearer (sw_[a-f\d]{64})$/.exec(String(req.headers.authorization ?? ''))?.[1] ?? '';
  // Кто делает запрос: { role, sid, token_id } или null. Без ACCESS_KEY (только localhost) — admin.
  // Bearer sw_… — для скриптов: без cookie, поэтому CSRF к нему неприменим.
  const principal = req => {
    if (!accessKey) return { role: 'admin', sid: null, token_id: null, via: 'local' };
    const bearer = bearerToken(req);
    if (bearer) { const t = accessTokens.verify(bearer); return t ? { role: t.role, sid: null, token_id: t.id, via: 'token', label: t.name } : null; }
    const s = sessions.get(sessionCookie(req));
    // Сессия, открытая по персональному токену, живёт не дольше самого токена (срок, отзыв)
    if (s?.token_id && !accessTokens.active(s.token_id)) { sessions.revoke(s.sid); return null; }
    return s ? { role: s.role, sid: s.sid, token_id: s.token_id, via: 'session', label: s.label } : null;
  };
  const assets = new Map([
    ['/', ['public/next/index.html', 'text/html; charset=utf-8']], ['/classic', ['public/index.html', 'text/html; charset=utf-8']], ['/app.js', ['public/app.js', 'text/javascript; charset=utf-8']],
    ['/style.css', ['public/style.css', 'text/css; charset=utf-8']], ['/favicon.svg', ['public/favicon.svg', 'image/svg+xml']],
    ['/upgrade.js', ['public/upgrade.js', 'text/javascript; charset=utf-8']], ['/upgrade.css', ['public/upgrade.css', 'text/css; charset=utf-8']], ['/guide.html', ['public/guide.html', 'text/html; charset=utf-8']],
    // Агент и установщики раздаются самим сервером по его TLS: хосту не нужен доступ к GitHub.
    // Секретов в них нет; ключ вводится на хосте отдельно.
    ['/agent.mjs', ['agent.mjs', 'text/javascript; charset=utf-8']],
    ['/install/linux.sh', ['deploy/agent/install-linux.sh', 'text/x-shellscript; charset=utf-8']],
    ['/install/windows.ps1', ['deploy/agent/install-windows.ps1', 'text/plain; charset=utf-8']],
    // Подпись агента и публичный ключ релизов (docs/signed-agent.md). Пока ключ не создан — 404.
    ['/agent.mjs.minisig', ['deploy/release/agent.mjs.minisig', 'text/plain; charset=utf-8']],
    ['/install/release.pub', ['deploy/release/stackwatch-release.pub', 'text/plain; charset=utf-8']],
    // Интерфейс Command Deck
    ['/next/app.js', ['public/next/app.js', 'text/javascript; charset=utf-8']], ['/next/style.css', ['public/next/style.css', 'text/css; charset=utf-8']]
  ]);
  // /next не использует inline-стили и innerHTML: строгая CSP + Trusted Types как защита от XSS через данные агентов.
  const strictCsp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
  // Сверка пакетов с CVE: по умолчанию выключена — хаб не ходит наружу без явного CVE_SOURCE=osv
  const cve = new CveScanner(store, { source: options.cveSource ?? process.env.CVE_SOURCE ?? 'off', fetchImpl: options.cveFetch, intervalHours: Math.max(1, Math.min(168, Number(process.env.CVE_SCAN_HOURS) || 12)) });
  // Инвентарь хостов («конфиг сервера»): последняя версия и история изменений
  const inventory = new Inventory(store);
  if (options.startEngine !== false) cve.start();
  // Последний полный список отпечатков файлов по хосту — для «Принять как норму» (в истории хранится только diff)
  const latestFim = new Map();
  const handler = async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    try {
      // Only the configured hostname is accepted: protects local control APIs from DNS rebinding.
      const onStatusHost = Boolean(statusHost) && String(req.headers.host ?? '').toLowerCase() === statusHost;
      // mTLS-листенер (свой порт) обслуживает только приём от агентов; Host там другой, а браузер
      // без клиентского сертификата нашего CA до HTTP не доходит — DNS rebinding неприменим.
      if (!req.socket.swMtls && req.headers.host !== new URL(origin).host && !onStatusHost) throw new InputError('Недопустимый Host.', 403);
      const url = new URL(req.url, origin);
      if (req.socket.swMtls && !/^\/api\/ingest\/[a-f\d-]{36}$/.test(url.pathname)) throw new InputError('Не найдено.', 404);
      const method = req.method;
      // Статус-страница: публичная, только GET/HEAD, без cookie и сессий. На STATUS_HOST — единственное, что есть.
      const statusPath = onStatusHost && url.pathname === '/' ? '/status' : url.pathname;
      if (statusPath === '/status.json' || statusAssets.has(statusPath)) {
        if (!['GET', 'HEAD'].includes(method)) throw new InputError('Только GET.', 405);
        const data = statusPage.payload();
        if (!data) throw new InputError('Не найдено.', 404);
        res.setHeader('Content-Security-Policy', strictCsp);
        if (statusPath === '/status.json') {
          // Данные публичные и без учётных данных: CORS * позволяет встроить статус в сайт или лаунчер игры
          res.setHeader('Cache-Control', 'public, max-age=15');
          res.setHeader('Access-Control-Allow-Origin', '*');
          return json(res, 200, data);
        }
        const [file, type] = statusAssets.get(statusPath);
        const content = readFileSync(path.join(root, ...file.split('/')));
        res.setHeader('Cache-Control', 'public, max-age=300');
        res.writeHead(200, { 'Content-Type': type, 'Content-Length': content.length });
        return res.end(method === 'HEAD' ? undefined : content);
      }
      if (onStatusHost) throw new InputError('Не найдено.', 404);
      if (url.pathname.startsWith('/api/ingest/')) { const t0 = process.hrtime.bigint(); res.once('finish', () => hubMetrics.observeIngest(res.statusCode, Number(process.hrtime.bigint() - t0) / 1e9)); }
      // Приём от push-агентов. Идёт ДО проверки Origin и cookie: агент не браузер,
      // он аутентифицируется подписью HMAC своим персональным ключом (lib/ingest.mjs).
      const ingest = url.pathname.match(/^\/api\/ingest\/([a-f\d-]{36})$/);
      if (ingest) {
        if (method !== 'POST') throw new InputError('Только POST.', 405);
        if (!req.headers['content-type']?.startsWith('application/json')) throw new InputError('Требуется application/json.', 415);
        const raw = await rawBody(req, INGEST_MAX_BYTES);
        const m = store.get(ingest[1]);
        // Одинаковый ответ для «нет такой проверки» и «неверная подпись»: не даём перебирать id
        if (!m || m.kind !== 'push' || !m.push_key) throw new InputError('Неверная подпись.', 401);
        const ts = verify({ key: m.push_key, monitorId: m.id, timestamp: req.headers['x-stackwatch-timestamp'], signature: req.headers['x-stackwatch-signature'], rawBody: raw, lastPushTs: store.state(m.id)?.last_push ?? 0 });
        let data; try { data = JSON.parse(raw.toString('utf8')); } catch { throw new InputError('Некорректный JSON.'); }
        const metrics = sanitizeMetrics(data);
        // Привязка сертификата к проверке (CN = id) и режим required — после HMAC, до записи
        mtls.check(req.socket, m.id);
        // Строки журнала — в отдельную таблицу с поиском, а не в историю проверок
        if (metrics.logs) { hostLogs.add(m.id, metrics.logs); delete metrics.logs; }
        store.markPush(m.id, ts);
        if (metrics.packages) { cve.inventory(m.id, metrics.packages); delete metrics.packages; }
        if (metrics.inventory) {
          const { changes, newRisks } = inventory.accept(m, metrics.inventory);
          delete metrics.inventory;
          // Оповещаем только о НОВЫХ рисках (кто-то включил вход по паролю и т.п.); прочие изменения — в истории окна хоста
          const ch = engine.channels(m);
          if (newRisks.length && m.enabled && Array.isArray(ch) && ch.length) store.enqueue(m, { id: randomUUID(), type: 'degraded', started_at: Date.now() }, `Конфиг сервера: ${newRisks.map(r => r.text).join('; ')}${changes.length ? ` (изменения: ${changes.slice(0, 5).join('; ')})` : ''}`.slice(0, 1000), Date.now(), ch);
        }
        if (metrics.fim) latestFim.set(m.id, fimBaseline(metrics.fim));
        // Эталон файлов (FIM) — с первого пакета, где он есть; в т.ч. для хостов, у которых эталон портов уже был
        if (metrics.fim && m.security_baseline && !m.security_baseline.files) {
          m.security_baseline = { ...m.security_baseline, files: fimBaseline(metrics.fim) };
          store.setSecurityBaseline(m.id, m.security_baseline);
        }
        // Первый security-пакет становится эталоном («нормой»): дальше тревожат только отличия от него
        if (!m.security_baseline && metrics.security?.listen_ports && metrics.security?.admins) {
          m.security_baseline = { ports: metrics.security.listen_ports, admins: metrics.security.admins, ...(metrics.fim ? { files: fimBaseline(metrics.fim) } : {}), at: Date.now() };
          store.setSecurityBaseline(m.id, m.security_baseline);
        }
        if (m.enabled) store.record(m, resultFromMetrics(m, metrics), Date.now(), engine.channels(m));
        anomalies.host(m, metrics, engine.channels(m));
        // Команда runbook (если оператор её запросил) уходит в ответе: агент сам её забирает
        const command = runbooks.afterIngest(m, metrics);
        return json(res, 202, { ok: true, interval_seconds: m.interval_seconds, ...(command ? { command } : {}) });
      }
      // Успешный вход в панель → проверка аномалий (новая сеть, тихие часы) после ответа
      if (url.pathname === '/api/login' && method === 'POST') res.once('finish', () => { if (res.statusCode === 200) try { anomalies.hub(clientIp(req), res.swAuditActor?.label ?? 'panel', engine.channels()); } catch (e) { console.error('Anomaly:', e.message); } });
      // Игровой SDK: сервер игры — HMAC серверным ключом; клиент — только крэши по публичному ключу.
      // До проверки Origin/cookie: это не браузерная сессия.
      const gameRoute = url.pathname.match(/^\/api\/game\/([a-f\d-]{36})\/(stats|crash)$/);
      if (gameRoute) {
        const [, gid, kind] = gameRoute, gm = store.get(gid);
        if (kind === 'crash') {
          // WebGL-билды шлют из браузера: CORS открыт только этому write-only маршруту, без cookie
          res.setHeader('Access-Control-Allow-Origin', '*'); res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-StackWatch-Client-Key'); res.setHeader('Access-Control-Allow-Methods', 'POST');
          if (method === 'OPTIONS') { res.writeHead(204); return res.end(); }
        }
        if (method !== 'POST') throw new InputError('Только POST.', 405);
        if (!req.headers['content-type']?.startsWith('application/json')) throw new InputError('Требуется application/json.', 415);
        const raw = await rawBody(req, GAME_MAX_BYTES);
        if (!gm || gm.kind !== 'game') throw new InputError(kind === 'crash' ? 'Неизвестная игра.' : 'Неверная подпись.', 401);
        if (kind === 'stats') game.server(gid, { timestamp: req.headers['x-stackwatch-timestamp'], signature: req.headers['x-stackwatch-signature'], raw });
        else game.crash(gid, req.headers['x-stackwatch-client-key'], clientIp(req), raw);
        game.evaluate(gm, engine.channels(gm));
        return json(res, 202, { ok: true });
      }
      // Gate (десктоп-клиент): свой Bearer-токен gate:read, без cookie. Только чтение,
      // поэтому CORS не нужен и не включается: браузерные страницы ответ не прочитают.
      if (url.pathname === '/api/gate/hosts') {
        if (method !== 'GET') throw new InputError('Только GET.', 405);
        if (!gateTokens.verify(req.headers.authorization)) throw new InputError('Неверный токен Gate.', 401);
        return json(res, 200, gateHosts(store.snapshot()));
      }
      // Bearer-токен sw_… браузер сам не подставит (нет CORS), поэтому Origin для него не нужен
      // Аудит по умолчанию: любое изменяющее действие в API (включая будущие маршруты) попадает
      // в журнал с итогом. Анонимные запросы, кроме попыток входа, не пишем — это шум.
      if (url.pathname.startsWith('/api/') && !['GET', 'HEAD'].includes(method)) {
        const actor = principal(req);
        if (actor || url.pathname === '/api/login') res.once('finish', () => { try { audit.fromRequest({ method, pathname: url.pathname, status: res.statusCode, actor: { ...(res.swAuditActor ?? actor), ip: clientIp(req) } }); } catch (e) { console.error('Audit: запись не удалась:', e.message); } });
      }
      if (!['GET', 'HEAD'].includes(method) && req.headers.origin !== origin && !bearerToken(req)) throw new InputError('Запрос разрешён только из этой панели.', 403);
      if (url.pathname === '/healthz' && method === 'GET') {
        if (!equal(req.headers.authorization ?? '', `Bearer ${healthToken}`)) throw new InputError('Требуется ключ наблюдателя.', 401);
        const now = Date.now(), { ok, overdue } = health(now);
        if (req.headers['x-pulsewatch-observer'] === 'watchdog') store.setSetting('watchdog_last_seen', now);
        return json(res, ok ? 200 : 503, { service: 'pulsewatch', version: '2.0.0', ok, timestamp: now, last_tick: engine.lastTick, overdue, warnings: hubMetrics.warnings(now), outbox: hubMetrics.outbox(now) });
      }
      if (url.pathname === '/metrics' && method === 'GET') {
        if (!equal(req.headers.authorization ?? '', `Bearer ${healthToken}`)) throw new InputError('Требуется ключ наблюдателя.', 401);
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
        return res.end(hubMetrics.prometheus({ engine }));
      }
      if (url.pathname === '/api/session' && method === 'GET') { const p = principal(req); return json(res, 200, { required: Boolean(accessKey), logged_in: Boolean(p), role: p?.role ?? null }); }
      if (url.pathname === '/api/login' && method === 'POST') {
        const ip = clientIp(req);
        const now = Date.now();
        for (const [key, v] of failures) if (now - v.since > 60000) failures.delete(key);
        // Вместо глобальной блокировки при переполнении вытесняем самые старые записи.
        while (failures.size >= 1000) failures.delete(failures.keys().next().value);
        // Ключ лимита: IPv4 целиком, IPv6 — по /64 (у атакующего обычно целая подсеть /64)
        const limitKey = loginLimitKey(ip);
        const attempt = failures.get(limitKey) ?? { since: now, count: 0 };
        if (attempt.count >= 5) throw new InputError('Слишком много попыток. Повторите через минуту.', 429);
        // Попытку резервируем ДО чтения тела: иначе параллельные запросы с медленным телом
        // все проходят проверку счётчика до первого инкремента (гонка, перебор без лимита)
        attempt.count++; failures.set(limitKey, attempt);
        const b = await body(req);
        // Вход либо аварийным ACCESS_KEY (admin), либо персональным токеном sw_… с его ролью
        const key = typeof b?.key === 'string' ? b.key : '';
        const viaToken = TOKEN_RE.test(key) ? accessTokens.verify(key, now) : null;
        const isMaster = !viaToken && Boolean(accessKey) && equal(key, accessKey);
        if (!viaToken && !isMaster) throw new InputError('Неверный ключ доступа.', 401);
        failures.delete(limitKey);
        const token = sessions.create({ role: viaToken ? viaToken.role : 'admin', token_id: viaToken?.id ?? null, label: viaToken ? viaToken.name : 'ACCESS_KEY', ip }, now);
        res.swAuditActor = { role: viaToken ? viaToken.role : 'admin', via: 'login', token_id: viaToken?.id ?? null, label: viaToken ? viaToken.name : 'ACCESS_KEY' };
        res.setHeader('Set-Cookie', `pw_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${sessionTtl / 1000}${origin.startsWith('https:') ? '; Secure' : ''}`);
        return json(res, 200, { ok: true, role: viaToken ? viaToken.role : 'admin' });
      }
      if (url.pathname.startsWith('/api/')) {
        const who = principal(req);
        if (!who) throw new InputError('Введите ключ доступа.', 401);
        // Права по таблице маршрутов (lib/access.mjs), по умолчанию — только admin
        const need = requiredRole(method, url.pathname);
        if (!can(who.role, need)) throw new InputError(`Недостаточно прав: нужна роль ${need}.`, 403);
        // Журнал аудита — только admin (маршрута нет в таблице прав → admin по умолчанию)
        if (url.pathname === '/api/audit' && method === 'GET') return json(res, 200, audit.list({ before: Number(url.searchParams.get('before')) || undefined, limit: Number(url.searchParams.get('limit')) || 100 }));
        if (url.pathname === '/api/audit/verify' && method === 'GET') {
          const seq = Number(url.searchParams.get('seq')), hash = url.searchParams.get('hash');
          return json(res, 200, audit.verify(Number.isSafeInteger(seq) && seq > 0 && /^[a-f\d]{64}$/.test(hash ?? '') ? { seq, hash } : null));
        }
        if (url.pathname === '/api/me' && method === 'GET') return json(res, 200, { role: who.role, via: who.via });
        // Роли, токены и сессии — только admin (по таблице прав)
        if (url.pathname === '/api/access/tokens' && method === 'GET') return json(res, 200, accessTokens.list());
        if (url.pathname === '/api/access/tokens' && method === 'POST') return json(res, 201, accessTokens.create(await body(req)));
        const accessToken = url.pathname.match(/^\/api\/access\/tokens\/([a-f\d-]{36})$/);
        if (accessToken && method === 'DELETE') { accessTokens.revoke(accessToken[1]); return json(res, 200, { ok: true, sessions_revoked: sessions.revokeWhere(s => s.token_id === accessToken[1]) }); }
        if (url.pathname === '/api/access/sessions' && method === 'GET') return json(res, 200, sessions.list(who.sid));
        // «Выйти везде, кроме этого браузера» — на случай утечки cookie или ACCESS_KEY
        if (url.pathname === '/api/access/sessions/revoke-others' && method === 'POST') return json(res, 200, { revoked: sessions.revokeWhere(s => s.sid !== who.sid) });
        const accessSession = url.pathname.match(/^\/api\/access\/sessions\/([a-f\d-]{36})$/);
        if (accessSession && method === 'DELETE') { if (!sessions.revoke(accessSession[1])) throw new InputError('Сессия не найдена.', 404); return json(res, 200, { ok: true }); }
        if (url.pathname === '/api/logout' && method === 'POST') { sessions.delete(sessionId(sessionCookie(req))); res.setHeader('Set-Cookie', 'pw_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'); return json(res, 200, { ok: true }); }
        if (url.pathname === '/api/snapshot' && method === 'GET') return json(res, 200, { ...store.snapshot(), engine: { started_at: startedAt, last_tick: engine.lastTick, active: engine.active.size, running: engine.running, error: engine.lastError }, settings: { version: '2.0.0', webhook_configured: Boolean(webhook), telegram: { ...notifications.public(), ...bot.status() }, retention_days: retentionDays, auth_enabled: Boolean(accessKey), origin, secure: origin.startsWith('https:'), backup: backups.status(), watchdog: { endpoint: `${origin}/healthz`, last_seen: store.setting('watchdog_last_seen') } } });
        if (url.pathname === '/api/notifications' && method === 'PUT') return json(res, 200, notifications.save(await body(req)));
        if (url.pathname === '/api/notifications/deliveries' && method === 'GET') return json(res, 200, store.deliveries());
        if (url.pathname === '/api/notifications/test' && method === 'POST') {
          const channel = engine.channels().find(c => c.channel === 'telegram');
          if (!channel) throw new InputError('Сначала сохраните и включите Telegram.');
          const last = store.setting('last_telegram_test', 0);
          if (Date.now() - last < 10000) throw new InputError('Повторная отправка доступна через 10 секунд.', 429);
          const now = Date.now(); store.setSetting('last_telegram_test', now);
          store.enqueue({ id: 'test', name: 'StackWatch', environment: 'prod' }, { id: randomUUID(), type: 'test', started_at: now }, 'Telegram подключён. Сюда будут приходить уведомления.', now, [channel]);
          return json(res, 202, { queued: true });
        }
        const retry = url.pathname.match(/^\/api\/notifications\/([a-f\d-]+)\/retry$/);
        if (retry && method === 'POST') {
          const updated = store.db.prepare('UPDATE outbox SET attempts=0,next_try=0,error=NULL WHERE id=? AND sent_at IS NULL AND cancelled_at IS NULL AND attempts>=5').run(retry[1]);
          if (!updated.changes) throw new InputError('Нет неудачной доставки для повторения.', 404);
          return json(res, 202, { queued: true });
        }
        if (url.pathname === '/api/backups' && method === 'POST') {
          if (Date.now() - (backups.status().last_attempt ?? 0) < 30000 && !backups.active) throw new InputError('Повторная копия доступна через 30 секунд.', 429);
          return json(res, 200, await backups.create());
        }
        // Игровой SDK: ключи (серверный показывается один раз) и статистика для окна хоста
        const gameAdmin = url.pathname.match(/^\/api\/game\/([a-f\d-]{36})\/(keys|telemetry)$/);
        if (gameAdmin) {
          const gm = store.get(gameAdmin[1]);
          if (!gm || gm.kind !== 'game') throw new InputError('Игровой сервер не найден.', 404);
          if (gameAdmin[2] === 'keys' && method === 'GET') return json(res, 200, game.publicInfo(gm.id));
          if (gameAdmin[2] === 'keys' && method === 'POST') return json(res, 201, game.issueKeys(gm.id));
          if (gameAdmin[2] === 'telemetry' && method === 'GET') return json(res, 200, game.stats(gm.id));
        }
        // Управление токенами Gate — только из админской сессии
        if (url.pathname === '/api/gate/tokens' && method === 'GET') return json(res, 200, gateTokens.list());
        if (url.pathname === '/api/gate/tokens' && method === 'POST') { const b = await body(req); return json(res, 201, gateTokens.create(b?.name)); }
        const gateToken = url.pathname.match(/^\/api\/gate\/tokens\/([a-f\d-]{36})$/);
        if (gateToken && method === 'DELETE') { gateTokens.revoke(gateToken[1]); return json(res, 200, { ok: true }); }
        // Настройки статус-страницы — из админки (по умолчанию только admin)
        if (url.pathname === '/api/status-page' && method === 'GET') return json(res, 200, statusPage.config());
        if (url.pathname === '/api/status-page' && method === 'PUT') return json(res, 200, statusPage.save(await body(req)));
        if (url.pathname === '/api/security/anomalies' && method === 'GET') return json(res, 200, anomalies.list());
        if (url.pathname === '/api/watchdog/key' && method === 'GET') return json(res, 200, { token: healthToken });
        if (url.pathname === '/api/monitors' && method === 'POST') {
          const config = validateMonitor(await body(req));
          const id = store.add(config); engine.tick();
          // Ключ push-агента показываем один раз, при создании; в snapshot он не попадает
          return json(res, 201, config.kind === 'push' ? { id, push_key: config.push_key } : { id });
        }
        // Runbooks: запуск (operator, подтверждение именем) и история
        const rb = url.pathname.match(/^\/api\/monitors\/([a-f\d-]{36})\/runbooks(?:\/([a-z0-9_-]+))?$/);
        if (rb && method === 'GET' && !rb[2]) return json(res, 200, { available: runbooks.advertised(store.get(rb[1]) ?? { id: rb[1] }), jobs: runbooks.list(rb[1]) });
        if (rb && method === 'POST' && rb[2]) { const b = await body(req); return json(res, 202, runbooks.request(store.get(rb[1]), rb[2], who, b?.confirm)); }
        // «Принять как норму»: эталон берётся из последнего пакета на сервере, а не из тела запроса
        const accept = url.pathname.match(/^\/api\/monitors\/([a-f\d-]+)\/security-baseline$/);
        if (accept && method === 'POST') {
          const last = JSON.parse(store.state(accept[1])?.result ?? 'null')?.metrics;
          const sec = last?.security;
          if (!sec?.listen_ports || !sec?.admins) throw new InputError('Агент ещё не прислал данные безопасности.', 409);
          // Файлы — из последнего пакета агента (после перезапуска хаба — со следующего пакета)
          const files = latestFim.get(accept[1]);
          store.setSecurityBaseline(accept[1], { ports: sec.listen_ports, admins: sec.admins, ...(files ? { files } : {}), at: Date.now() });
          return json(res, 200, { ok: true });
        }
        // mTLS: статус, пин отпечатка на проверку и отзыв сертификата — только из админской сессии
        const mtlsRoute = url.pathname.match(/^\/api\/monitors\/([a-f\d-]{36})\/mtls$/);
        if (mtlsRoute) {
          if (!store.get(mtlsRoute[1])) throw new InputError('Сервер не найден.', 404);
          if (method === 'GET') return json(res, 200, mtls.status(mtlsRoute[1]));
          if (method === 'PUT') { const b = await body(req); return json(res, 200, { pinned: mtls.pin(mtlsRoute[1], normalizeFingerprint(b?.fingerprint)) }); }
          if (method === 'DELETE') return json(res, 200, { pinned: mtls.pin(mtlsRoute[1], null) });
        }
        if (url.pathname === '/api/mtls/revoke' && method === 'POST') { const b = await body(req); return json(res, 200, { revoked: mtls.revoke(b?.fingerprint) }); }
        const rotate = url.pathname.match(/^\/api\/monitors\/([a-f\d-]+)\/push-key$/);
        if (rotate && method === 'POST') { const key = newPushKey(); store.rotatePushKey(rotate[1], key); return json(res, 200, { push_key: key }); }
        // Глобальные окна обслуживания: весь парк, окружение или список хостов
        if (url.pathname === '/api/maintenance/windows' && method === 'GET') { const now = Date.now(); return json(res, 200, { windows: store.setting('maintenance_windows', []), active: store.all().filter(m => globalWindowFor(m, now)).map(m => m.id) }); }
        if (url.pathname === '/api/maintenance/windows' && method === 'PUT') {
          const windows = validateGlobalWindows((await body(req))?.windows);
          store.setSetting('maintenance_windows', windows); setGlobalWindows(windows); store.syncMaintenance(Date.now());
          return json(res, 200, { windows });
        }
        if (url.pathname === '/api/check' && method === 'POST') { let count = 0; for (const m of store.all()) if (engine.request(m.id)) count++; return json(res, 202, { queued: count }); }
        // Поиск по журналу хоста: q — слова (без синтаксиса FTS), priority — максимум (0 emerg … 7 debug)
        const logsRoute = url.pathname.match(/^\/api\/monitors\/([a-f\d-]{36})\/logs$/);
        if (logsRoute && method === 'GET') return json(res, 200, hostLogs.search(logsRoute[1], { q: url.searchParams.get('q') ?? '', priority: url.searchParams.has('priority') ? Number(url.searchParams.get('priority')) : 7, limit: Number(url.searchParams.get('limit')) || 100, before: url.searchParams.has('before') ? Number(url.searchParams.get('before')) : null }));
        const match = url.pathname.match(/^\/api\/monitors\/([a-f\d-]+)(?:\/(history|check|detail))?$/);
        if (match) {
          const [, id, action] = match;
          const m = store.get(id);
          if (!m) throw new InputError('Сервер не найден.', 404);
          if (method === 'GET' && action === 'history') return json(res, 200, store.history(id));
          if (method === 'GET' && action === 'detail') return json(res, 200, { now: Date.now(), monitor: store.snapshot().monitors.find(m => m.id === id), checks: store.history(id), series: store.series(id, url.searchParams.get('range') ?? '24h'), retention_days: retentionDays, cve: m.kind === 'push' ? cve.report(id) : null });
          if (method === 'POST' && action === 'check') return json(res, 202, { queued: engine.request(id) });
          if (method === 'PUT' && !action) { store.update(id, validateMonitor(limitFields(who.role, await body(req)), m)); engine.tick(); return json(res, 200, { ok: true }); }
          if (method === 'DELETE' && !action) {
            // Вместе с хостом удаляем его ключи SDK и пин сертификата: не оставляем «висящих» секретов
            hostLogs.removeMonitor(id); if (game.keys()[id]) game.forget(id); if (mtls.pins()[id]) mtls.pin(id, null);
            store.remove(id); return json(res, 200, { ok: true });
          }
        }
        // Пауза оповещений по серверу (то же, что кнопка «Пауза» в Telegram); minutes=0 — снять
        const mute = url.pathname.match(/^\/api\/monitors\/([a-f\d-]+)\/mute$/);
        if (mute && method === 'POST') { const b = await body(req); return json(res, 200, { muted_until: store.mute(mute[1], b?.minutes) }); }
        // Снимки процессов при просадках тикрейта
        // Конфиг сервера (инвентарь): ОС, железо, адреса, настройки безопасности, история изменений
        const invRoute = url.pathname.match(/^\/api\/monitors\/([a-f\d-]{36})\/inventory$/);
        if (invRoute && method === 'GET') { if (!store.get(invRoute[1])) throw new InputError('Сервер не найден.', 404); return json(res, 200, inventory.report(invRoute[1])); }
        const snaps = url.pathname.match(/^\/api\/monitors\/([a-f\d-]{36})\/snapshots$/);
        if (snaps && method === 'GET') return json(res, 200, snapshots.list(snaps[1]));
        const ack = url.pathname.match(/^\/api\/incidents\/([a-f\d-]+)\/ack$/);
        if (ack && method === 'POST') { store.acknowledge(ack[1]); return json(res, 200, { ok: true }); }
        throw new InputError('Не найдено.', 404);
      }
      // Старый адрес Command Deck: постоянный редирект на главную (путь фиксирован — не open redirect)
      if (url.pathname === '/next' && ['GET', 'HEAD'].includes(method)) { res.writeHead(301, { Location: '/' }); return res.end(); }
      const asset = assets.get(url.pathname);
      if (!asset || !['GET', 'HEAD'].includes(method)) throw new InputError('Не найдено.', 404);
      if (url.pathname === '/' || url.pathname.startsWith('/next/')) res.setHeader('Content-Security-Policy', strictCsp);
      // Пути фиксированы в карте assets — пользовательский ввод в путь файла не попадает (нет path traversal)
      let content;
      try { content = readFileSync(path.join(root, ...asset[0].split('/'))); } catch (e) { if (e.code === 'ENOENT') throw new InputError('Не найдено.', 404); throw e; }
      res.writeHead(200, { 'Content-Type': asset[1], 'Content-Length': content.length });
      res.end(method === 'HEAD' ? undefined : content);
    } catch (e) {
      if (!res.headersSent) json(res, e.status ?? 500, { error: e.status ? e.message : 'Внутренняя ошибка сервера.' });
      else res.end();
      if (!e.status) console.error('Request error:', e.message);
    }
  };
  const server = http.createServer(handler);
  server.requestTimeout = 15000; server.headersTimeout = 10000;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
  await mtls.listen(host, handler);
  origin = publicOrigin || `http://${host === '::1' ? '[::1]' : host}:${server.address().port}`;
  if (options.startEngine !== false) { engine.start(); bot.start(); }
  const heartbeat = startHeartbeat({ url: options.heartbeatUrl ?? process.env.HEARTBEAT_URL ?? '', seconds: Number(process.env.HEARTBEAT_SECONDS) || 60, healthy: () => health().ok, fetchImpl: options.heartbeatFetch });
  // Якорь при старте и раз в час: голова цепочки уходит в журнал процесса
  audit.anchor(); const anchorTimer = setInterval(() => audit.anchor(), 3600000); anchorTimer.unref();
  const gamePrune = setInterval(() => { try { game.prune(retentionDays); } catch { /* следующая попытка через час */ } }, 3600000); gamePrune.unref();
  const logsPrune = setInterval(() => { try { hostLogs.prune(retentionDays); } catch { /* повтор через час */ } }, 3600000); logsPrune.unref();
  return { origin, store, engine, server, notifications, backups, bot, hubMetrics, audit, game, runbooks, hostLogs, async close() { await bot.stop(); await engine.stop(); if (backups.active) await backups.active.catch(() => {}); await new Promise(resolve => { server.close(resolve); server.closeIdleConnections(); }); await mtls.close(); heartbeat?.stop(); clearInterval(anchorTimer); clearInterval(gamePrune); clearInterval(logsPrune); store.close(); }, mtls };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const app = await createApp();
    console.log(`StackWatch running at ${app.origin}`);
    console.log('Keep this process running for continuous checks. Ctrl+C to stop.');
    if (!app.backups.status().encrypted) console.warn('Backups are NOT encrypted: keys and ACCESS_KEY are excluded from them. Set BACKUP_AGE_RECIPIENTS for complete encrypted backups (docs/backups.md).');
    let stopping = false;
    for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, async () => { if (stopping) return; stopping = true; await app.close(); process.exit(0); });
  } catch (e) { console.error(e.message); process.exit(1); }
}
