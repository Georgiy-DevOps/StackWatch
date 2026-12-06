import { probe } from './probe.mjs';
import { silenceResult } from './ingest.mjs';
import { destinationId, sendNotification } from './notifications.mjs';
import { diskForecasts, etaText } from './forecast.mjs';
import { inMaintenance } from './maintenance.mjs';

export class Engine {
  constructor(store, { webhook = '', webhookToken = '', retentionDays = 7, concurrency = 8, notifications = null, sender = sendNotification, backups = null, bot = null, forecastAlertHours = 48 } = {}) {
    this.store = store; this.webhook = webhook; this.webhookToken = webhookToken;
    this.retentionDays = retentionDays; this.concurrency = concurrency;
    this.active = new Map(); this.running = false; this.lastTick = null; this.prunedAt = 0; this.notifying = false;
    this.notifications = notifications; this.sender = sender; this.backups = backups; this.lastError = null; this.bot = bot;
    this.forecastAlertHours = forecastAlertHours; this.forecastAt = 0;
  }
  channels(m = null) {
    const channels = [];
    if (this.webhook) channels.push({ channel: 'webhook', destination: destinationId([this.webhook, this.webhookToken]), url: this.webhook, token: this.webhookToken });
    const tg = this.notifications?.get();
    if (tg?.enabled && (!m || !tg.only_prod || m.environment === 'prod')) channels.push({ channel: 'telegram', destination: destinationId([tg.chat_id, tg.token]), token: tg.token, chat_id: tg.chat_id });
    return channels;
  }
  start() { this.running = true; this.tick(); this.timer = setInterval(() => this.tick(), 1000); }
  tick() {
    if (!this.running) return;
    this.lastTick = Date.now();
    try {
      if (this.lastTick - this.prunedAt > 3600000) { this.store.prune(this.retentionDays); this.prunedAt = this.lastTick; }
      this.store.syncMaintenance(this.lastTick);
      this.store.remind(this.lastTick, m => this.channels(m));
      this.store.flushCorrelated(this.lastTick, m => this.channels(m));
      for (const m of this.store.all().filter(m => m.enabled).sort((a, b) => this.store.state(a.id).next_check - this.store.state(b.id).next_check)) {
        if (this.active.size >= this.concurrency) break;
        if (!this.active.has(m.id) && this.store.state(m.id).next_check <= this.lastTick) this.run(m);
      }
      if (this.channels().length && !this.notifying) this.deliver().catch(() => { this.lastError = 'Ошибка очереди уведомлений'; });
      // Прогноз дисков пересчитываем раз в 10 минут: это агрегирующий запрос по суткам истории
      if (this.lastTick - this.forecastAt >= 600000) { this.forecastAt = this.lastTick; this.updateForecasts(this.lastTick); }
      this.backups?.tick(this.lastTick);
      this.lastError = null;
    } catch { this.lastError = 'Ошибка службы мониторинга'; console.error(this.lastError); }
  }
  run(m) {
    if (this.active.has(m.id) || this.active.size >= this.concurrency) return false;
    if (m.kind === 'push') return this.watchPush(m);
    // onResult — хук до записи (снимок процессов при просадке тикрейта, lib/perfsnapshot.mjs)
    const task = probe(m).then(result => { this.onResult?.(m, result); return this.store.record(m, result, Date.now(), this.channels(m)); }).catch(() => { this.lastError = 'Не удалось сохранить проверку'; console.error(this.lastError); }).finally(() => this.active.delete(m.id));
    this.active.set(m.id, task);
    return true;
  }
  // Push-проверку сервер не опрашивает: он только замечает, что агент замолчал.
  // Порог — 3 интервала + таймаут, чтобы одна потерянная отправка не будила дежурного.
  watchPush(m, now = Date.now()) {
    const state = this.store.state(m.id);
    const since = state.last_push ?? m.created_at;
    const silent = now - since;
    if (silent > m.interval_seconds * 3000 + m.timeout_ms) this.store.record(m, silenceResult(silent), now, this.channels(m));
    else this.store.db.prepare('UPDATE states SET next_check=? WHERE monitor_id=?').run(Math.max(now + 1000, since + m.interval_seconds * 3000 + m.timeout_ms + 1), m.id);
    return true;
  }
  updateForecasts(now = Date.now()) {
    const notified = this.store.setting('forecast_notified', {});
    for (const k of Object.keys(notified)) if (now - notified[k] > 86400000) delete notified[k];
    const live = new Set();
    for (const m of this.store.all().filter(m => m.enabled && (m.kind === 'push' || m.kind === 'agent'))) {
      live.add(m.id);
      const volumes = diskForecasts(this.store, m, now);
      this.store.forecasts.set(m.id, { at: now, volumes });
      if (!this.forecastAlertHours || inMaintenance(m, now)) continue;
      // Алертим только уверенный тренд (R² ≥ 0.6) и не чаще раза в 12 ч на том
      for (const v of volumes) {
        const key = `${m.id}|${v.mount}`;
        if (v.trend !== 'growing' || v.r2 < 0.6 || v.eta_full_hours > this.forecastAlertHours || now - (notified[key] ?? 0) < 12 * 3600000) continue;
        notified[key] = now;
        const text = `Том ${v.mount}: занято ${v.used}%, растёт на ${v.slope_per_hour}%/ч — заполнится через ${etaText(v.eta_full_hours)}`;
        this.store.transaction(() => this.store.enqueue(m, { id: null, type: 'forecast', severity: 'degraded', started_at: now, cause: text, forecast: { mount: v.mount, used: v.used, slope_per_hour: v.slope_per_hour, eta_full_hours: v.eta_full_hours, r2: v.r2 } }, text, now, this.channels(m)));
      }
    }
    for (const id of this.store.forecasts.keys()) if (!live.has(id)) this.store.forecasts.delete(id);
    this.store.setSetting('forecast_notified', notified);
  }
  request(id) {
    const m = this.store.get(id), state = this.store.state(id);
    if (!m?.enabled || this.active.has(id) || (state.last_checked && Date.now() - state.last_checked < 5000)) return false;
    this.store.db.prepare('UPDATE states SET next_check=0 WHERE monitor_id=?').run(id);
    this.tick();
    return true;
  }
  async deliver() {
    if (this.notifying) return;
    this.notifying = true;
    try {
      // Each channel retains its own ordering; a failed webhook never blocks Telegram.
      await Promise.all(this.channels().map(async channel => {
        const row = this.store.db.prepare('SELECT * FROM outbox WHERE channel=? AND sent_at IS NULL AND cancelled_at IS NULL AND attempts<5 ORDER BY rowid LIMIT 1').get(channel.channel);
        if (!row || row.next_try > Date.now()) return;
        if (row.destination && row.destination !== channel.destination) { this.store.db.prepare("UPDATE outbox SET cancelled_at=?,error='Получатель изменён' WHERE id=?").run(Date.now(), row.id); return; }
        const event = JSON.parse(row.payload), monitor = this.store.get(event.monitor.id);
        if (event.event !== 'test' && monitor && !this.channels(monitor).some(c => c.channel === channel.channel)) { this.store.db.prepare("UPDATE outbox SET cancelled_at=?,error='Исключено фильтром канала' WHERE id=?").run(Date.now(), row.id); return; }
        try {
          // Кнопки «Принять»/«Пауза» — свежие одноразовые nonce на каждую попытку отправки
          if (channel.channel === 'telegram' && this.bot) event.actions = this.bot.buttons(event) ?? undefined;
          const sent = await this.sender(channel, event);
          if (event.actions && sent?.message_id) this.store.bindActions(event.actions.map(a => a.nonce), channel.chat_id, sent.message_id);
          this.store.db.prepare('UPDATE outbox SET sent_at=?,attempts=attempts+1,error=NULL WHERE id=?').run(Date.now(), row.id);
        } catch (e) {
          const retry = Math.max(5000 * 2 ** row.attempts, (e.retryAfter || 0) * 1000);
          this.store.db.prepare('UPDATE outbox SET attempts=attempts+1,next_try=?,error=? WHERE id=?').run(Date.now() + retry, 'Не удалось доставить уведомление. Проверьте канал и доступ к сети.', row.id);
        }
      }));
    } finally { this.notifying = false; }
  }
  async stop() { this.running = false; clearInterval(this.timer); await Promise.allSettled([...this.active.values()]); while (this.notifying) await new Promise(r => setTimeout(r, 20)); if (this.backups?.active) await this.backups.active.catch(() => {}); }
}
