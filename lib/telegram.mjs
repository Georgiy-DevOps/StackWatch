// Дежурство из Telegram: кнопки «Принять» и «Пауза» под алертами.
//
// Модель угроз и защита:
// - Входящих портов нет: обновления забираем long polling (getUpdates) — исходящий HTTPS,
//   nginx и webhook не нужны, подделать запрос «от Telegram» снаружи нельзя.
// - Нажатие принимается только из настроенного чата и только от разрешённых user_id
//   (TELEGRAM_ALLOWED_USER_IDS; для личного чата по умолчанию — его владелец).
// - callback_data = случайный 128-битный nonce, привязанный к chat_id + message_id,
//   одноразовый (атомарный UPDATE ... RETURNING) и с истечением — replay и подбор бесполезны.
// - Токен бота в логи не пишется: в ошибках только код HTTP / описание без URL.
// - Ответы — простой текст без parse_mode (данные агентов не превращаются в разметку).

import { actionKeyboard } from './notifications.mjs';

const NONCE = /^sw:([A-Za-z0-9_-]{22})$/;
const sleep = (ms, signal) => new Promise(resolve => { const t = setTimeout(resolve, ms); signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true }); });

export function parseAllowedUsers(value = '') {
  const list = String(value).split(',').map(v => v.trim()).filter(Boolean);
  if (list.some(v => !/^\d{1,15}$/.test(v))) throw Error('TELEGRAM_ALLOWED_USER_IDS: список числовых user_id через запятую.');
  return [...new Set(list)];
}

export class TelegramBot {
  constructor(store, notifications, { allowedUsers = [], enabled = true, pauseMinutes = 60, fetchImpl = fetch, base = 'https://api.telegram.org', pollTimeout = 25 } = {}) {
    this.store = store; this.notifications = notifications; this.allowedUsers = allowedUsers; this.enabled = enabled;
    this.pauseMinutes = Math.max(5, Math.min(1440, Math.round(pauseMinutes) || 60));
    this.fetch = fetchImpl; this.base = base; this.pollTimeout = pollTimeout;
    this.running = false; this.error = null; this.denied = 0; this.loop = null; this.abort = null;
  }
  // null — кнопки выключены. Нужен числовой chat_id: с @каналом сверить источник нажатия нельзя.
  config() {
    const tg = this.notifications?.get();
    if (!this.enabled || !tg?.enabled || !tg.token || !/^-?\d+$/.test(tg.chat_id)) return null;
    // Без явного списка разрешаем только владельца личного чата; в группе список обязателен.
    const users = this.allowedUsers.length ? this.allowedUsers : (Number(tg.chat_id) > 0 ? [tg.chat_id] : []);
    return users.length ? { token: tg.token, chat: tg.chat_id, users } : null;
  }
  status() {
    const tg = this.notifications?.get();
    if (!this.enabled) return { actions: 'off', reason: 'Отключено (TELEGRAM_ACTIONS=0).' };
    if (!tg?.enabled) return { actions: 'off', reason: 'Telegram выключен.' };
    if (!/^-?\d+$/.test(tg.chat_id)) return { actions: 'off', reason: 'Кнопкам нужен числовой Chat ID.' };
    if (!this.config()) return { actions: 'off', reason: 'Для группы задайте TELEGRAM_ALLOWED_USER_IDS.' };
    return { actions: this.error ? 'error' : 'on', reason: this.error, denied: this.denied, pause_minutes: this.pauseMinutes };
  }
  // Кнопки для исходящего алерта (engine.deliver). Возвращает null, если кнопки не нужны.
  buttons(event, now = Date.now()) {
    if (!this.config() || !['down', 'degraded', 'reminder', 'correlated'].includes(event.event) || !event.incident_id) return null;
    const incident = this.store.db.prepare('SELECT * FROM incidents WHERE id=? AND ended_at IS NULL').get(event.incident_id);
    if (!incident) return null;
    const list = [{ action: 'pause', minutes: this.pauseMinutes, monitor_id: incident.monitor_id, incident_id: incident.id }];
    if (!incident.acknowledged) list.unshift({ action: 'ack', monitor_id: incident.monitor_id, incident_id: incident.id });
    return this.store.createActions(list, now);
  }
  async call(token, method, payload, timeoutMs = 10000, signal = null) {
    const signals = [AbortSignal.timeout(timeoutMs), ...(signal ? [signal] : [])];
    const response = await this.fetch(`${this.base}/bot${token}/${method}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload), signal: AbortSignal.any(signals), redirect: 'error' });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.ok !== true) { const e = new Error(`Telegram ${method}: HTTP ${response.status}`); e.status = response.status; e.retryAfter = Number(data.parameters?.retry_after) || 0; throw e; }
    return data.result;
  }
  // Обработка одного обновления. Возвращает код результата (для тестов и счётчиков).
  async handle(update, cfg = this.config(), now = Date.now()) {
    const q = update?.callback_query;
    if (!q || !cfg) return 'ignored';
    const answer = text => this.call(cfg.token, 'answerCallbackQuery', { callback_query_id: String(q.id), text }).catch(() => {});
    const chatId = String(q.message?.chat?.id ?? ''), userId = String(q.from?.id ?? ''), messageId = q.message?.message_id;
    if (chatId !== cfg.chat || !cfg.users.includes(userId)) { this.denied++; await answer('Нет доступа.'); return 'denied'; }
    const nonce = NONCE.exec(String(q.data ?? ''))?.[1];
    const row = nonce && Number.isSafeInteger(messageId) ? this.store.consumeAction(nonce, chatId, messageId, now) : null;
    if (!row) { await answer('Кнопка устарела или уже нажата.'); return 'stale'; }
    const monitor = this.store.get(row.monitor_id);
    let text, reply;
    if (row.action === 'ack') {
      const open = this.store.db.prepare('SELECT 1 FROM incidents WHERE id=? AND ended_at IS NULL').get(row.incident_id);
      if (!open) { text = 'Инцидент уже закрыт.'; }
      else { this.store.acknowledge(row.incident_id, `tg:${userId}`); text = 'Принято. Напоминания остановлены.'; reply = `✅ Инцидент принят: ${monitor?.name ?? 'сервер'}`; }
    } else if (row.action.startsWith('pause:')) {
      const minutes = Number(row.action.slice(6));
      if (!monitor) text = 'Сервер уже удалён.';
      else { const until = this.store.mute(monitor.id, minutes, now); text = `Пауза оповещений на ${minutes} мин.`; reply = `⏸ Оповещения по «${monitor.name}» на паузе до ${new Date(until).toISOString().slice(11, 16)} UTC. Проверки продолжаются.`; }
    } else text = 'Неизвестное действие.';
    await answer(text);
    // Оставляем под сообщением только ещё не нажатые кнопки
    const rest = this.store.liveActions(chatId, messageId, now).map(a => ({ action: a.action.split(':')[0], minutes: Number(a.action.split(':')[1]) || 0, nonce: a.nonce }));
    await this.call(cfg.token, 'editMessageReplyMarkup', { chat_id: chatId, message_id: messageId, reply_markup: rest.length ? actionKeyboard(rest) : { inline_keyboard: [] } }).catch(() => {});
    if (reply) await this.call(cfg.token, 'sendMessage', { chat_id: chatId, text: reply.slice(0, 1000), reply_parameters: { message_id: messageId, allow_sending_without_reply: true }, link_preview_options: { is_disabled: true } }).catch(() => {});
    return row.action.split(':')[0];
  }
  // Смещение getUpdates привязано к id бота (публичная часть токена до «:»): смена бота начинает с нуля.
  offset(token) { const s = this.store.setting('telegram_offset'); return s?.bot === token.split(':')[0] ? s.offset : 0; }
  async pollOnce(signal = null) {
    const cfg = this.config();
    if (!cfg) return false;
    const updates = await this.call(cfg.token, 'getUpdates', { offset: this.offset(cfg.token), timeout: this.pollTimeout, allowed_updates: ['callback_query'] }, (this.pollTimeout + 10) * 1000, signal);
    for (const u of Array.isArray(updates) ? updates : []) {
      if (!Number.isSafeInteger(u?.update_id)) continue;
      // Сначала сдвигаем offset: даже если обработка упадёт, обновление не будет крутиться бесконечно
      this.store.setSetting('telegram_offset', { bot: cfg.token.split(':')[0], offset: u.update_id + 1 });
      try { await this.handle(u, cfg); } catch { console.error('Telegram: не удалось обработать нажатие кнопки.'); }
    }
    this.error = null;
    return true;
  }
  start() {
    if (this.running) return;
    this.running = true; this.abort = new AbortController();
    const signal = this.abort.signal;
    this.loop = (async () => {
      let backoff = 1000;
      while (this.running) {
        try {
          if (!(await this.pollOnce(signal))) { await sleep(5000, signal); continue; }
          backoff = 1000;
        } catch (e) {
          if (!this.running) break;
          // 409 — у бота настроен webhook или его опрашивает другой процесс
          this.error = e.status === 409 ? 'Конфликт getUpdates: у бота есть webhook или второй опрашивающий процесс (deleteWebhook).' : e.status === 401 ? 'Telegram отклонил токен бота.' : 'Нет связи с Telegram, повторяем.';
          await sleep(Math.max(backoff, e.retryAfter * 1000), signal); backoff = Math.min(backoff * 2, 60000);
        }
      }
    })();
  }
  async stop() { this.running = false; this.abort?.abort(); await this.loop; }
}
