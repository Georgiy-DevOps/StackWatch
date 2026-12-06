import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../lib/store.mjs';
import { validateMonitor } from '../lib/probe.mjs';
import { NotificationSettings, sendNotification } from '../lib/notifications.mjs';
import { Engine } from '../lib/engine.mjs';
import { TelegramBot, parseAllowedUsers } from '../lib/telegram.mjs';

const TOKEN = '12345:fakeTokenForButtonsTest';
const cfg = (values = {}) => validateMonitor({ name: 'game-eu-01', target: 'http://127.0.0.1:1', failure_threshold: 1, repeat_minutes: 5, ...values });
const down = { healthy: false, status: 'down', latency: 0, detail: 'Connection failed', metrics: null, tls_days: null };
const up = { healthy: true, status: 'up', latency: 5, detail: 'OK', metrics: null, tls_days: null };

// Фейковый Bot API: пишет вызовы, getUpdates отдаёт заранее заданную очередь
function fakeTelegram() {
  const calls = [], updates = []; let messageId = 100;
  const fetchImpl = async (url, options) => {
    const method = url.split('/').pop(), body = JSON.parse(options.body);
    calls.push({ method, body, url });
    const result = method === 'sendMessage' ? { message_id: ++messageId } : method === 'getUpdates' ? updates.splice(0) : true;
    return new Response(JSON.stringify({ ok: true, result }), { status: 200 });
  };
  return { calls, updates, fetchImpl };
}

function setup({ chat = '555', allowed = [] } = {}) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-tg-')), store = new Store(':memory:');
  const notifications = new NotificationSettings(store, dir); notifications.save({ enabled: true, token: TOKEN, chat_id: chat });
  const tg = fakeTelegram();
  const bot = new TelegramBot(store, notifications, { allowedUsers: allowed, fetchImpl: tg.fetchImpl });
  const engine = new Engine(store, { notifications, bot, sender: (c, e) => sendNotification(c, e, { fetchImpl: tg.fetchImpl }) });
  const id = store.add(cfg()), m = store.get(id);
  return { dir, store, bot, engine, tg, id, m, chat, close() { store.close(); rmSync(dir, { recursive: true, force: true }); } };
}
const press = (ctx, button, { chat = ctx.chat, user = ctx.chat, message } = {}) => {
  const sent = ctx.tg.calls.filter(c => c.method === 'sendMessage' && c.body.reply_markup).at(-1);
  const data = sent.body.reply_markup.inline_keyboard[0][button].callback_data;
  return { update_id: Math.floor(Math.random() * 1e9), callback_query: { id: 'q1', data, from: { id: Number(user) }, message: { message_id: message ?? 101, chat: { id: Number(chat) } } } };
};

test('алерт уходит с кнопками; callback_data — только nonce ≤64 байт, без parse_mode', async () => {
  const ctx = setup();
  try {
    ctx.store.record(ctx.m, down, Date.now(), ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    const msg = ctx.tg.calls.find(c => c.method === 'sendMessage');
    assert.ok(!('parse_mode' in msg.body));
    const buttons = msg.body.reply_markup.inline_keyboard[0];
    assert.deepEqual(buttons.map(b => b.text), ['✅ Принять', '⏸ Пауза 1 ч']);
    for (const b of buttons) { assert.match(b.callback_data, /^sw:[A-Za-z0-9_-]{22}$/); assert.ok(Buffer.byteLength(b.callback_data) <= 64); }
    assert.ok(!JSON.stringify(buttons).includes(ctx.id), 'id сервера не утекает в callback_data');
  } finally { ctx.close(); }
});

test('«Принять» из Telegram: инцидент принят, повторное нажатие (replay) отклонено', async () => {
  const ctx = setup();
  try {
    ctx.store.record(ctx.m, down, Date.now(), ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    const u = press(ctx, 0);
    assert.equal(await ctx.bot.handle(u), 'ack');
    const incident = ctx.store.snapshot().incidents[0];
    assert.equal(incident.acknowledged, 1); assert.equal(incident.ack_by, 'tg:555');
    assert.equal(await ctx.bot.handle(u), 'stale');
    // Под сообщением осталась только «Пауза»
    const edit = ctx.tg.calls.filter(c => c.method === 'editMessageReplyMarkup').at(-1);
    assert.equal(edit.body.reply_markup.inline_keyboard[0].length, 1);
  } finally { ctx.close(); }
});

test('чужой чат, чужой пользователь и другое сообщение — отказ', async () => {
  const ctx = setup({ chat: '-1001234', allowed: ['42'] });
  try {
    ctx.store.record(ctx.m, down, Date.now(), ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    assert.equal(await ctx.bot.handle(press(ctx, 0, { chat: '-1009999', user: '42' })), 'denied');
    assert.equal(await ctx.bot.handle(press(ctx, 0, { user: '777' })), 'denied');
    assert.equal(await ctx.bot.handle(press(ctx, 0, { user: '42', message: 999 })), 'stale');
    assert.equal(ctx.bot.denied, 2);
    assert.equal(ctx.store.snapshot().incidents[0].acknowledged, 0);
    assert.equal(await ctx.bot.handle(press(ctx, 0, { user: '42' })), 'ack');
  } finally { ctx.close(); }
});

test('группа без списка user_id и @канал — кнопок нет (нельзя проверить, кто нажал)', () => {
  for (const chat of ['-1001234', '@my_alerts']) {
    const ctx = setup({ chat });
    try { assert.equal(ctx.bot.config(), null); assert.equal(ctx.bot.status().actions, 'off'); } finally { ctx.close(); }
  }
  assert.throws(() => parseAllowedUsers('42, abc'));
  assert.deepEqual(parseAllowedUsers(' 42,42 ,7'), ['42', '7']);
});

test('просроченная и подделанная кнопка отклоняются', async () => {
  const ctx = setup();
  try {
    ctx.store.record(ctx.m, down, Date.now(), ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    const u = press(ctx, 0);
    assert.equal(await ctx.bot.handle(u, ctx.bot.config(), Date.now() + 13 * 3600000), 'stale');
    const forged = press(ctx, 0); forged.callback_query.data = 'sw:AAAAAAAAAAAAAAAAAAAAAA';
    assert.equal(await ctx.bot.handle(forged), 'stale');
    forged.callback_query.data = 'ack:' + ctx.id;
    assert.equal(await ctx.bot.handle(forged), 'stale');
  } finally { ctx.close(); }
});

test('«Пауза»: напоминания и новые тревоги молчат, восстановление приходит, проверки идут', async () => {
  const ctx = setup();
  try {
    const t = Date.now();
    ctx.store.record(ctx.m, down, t, ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    assert.equal(await ctx.bot.handle(press(ctx, 1), ctx.bot.config(), t), 'pause');
    assert.ok(ctx.store.snapshot(t).monitors[0].muted_until > t);
    const before = ctx.tg.calls.filter(c => c.method === 'sendMessage').length;
    ctx.store.remind(t + 10 * 60000, m => ctx.engine.channels(m));
    assert.equal(ctx.store.db.prepare("SELECT COUNT(*) n FROM outbox WHERE json_extract(payload,'$.event')='reminder'").get().n, 0);
    ctx.store.record(ctx.m, up, t + 60000, ctx.engine.channels(ctx.m));
    ctx.store.record(ctx.m, up, t + 120000, ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    const after = ctx.tg.calls.filter(c => c.method === 'sendMessage').slice(before);
    assert.ok(after.some(c => /Восстановление/.test(c.body.text)));
    assert.ok(after.every(c => !c.body.reply_markup), 'у восстановления нет кнопок');
    assert.equal(ctx.store.history(ctx.id).length, 3);
  } finally { ctx.close(); }
});

test('getUpdates: только callback_query, offset сдвигается, токен не попадает в ошибку', async () => {
  const ctx = setup();
  try {
    ctx.store.record(ctx.m, down, Date.now(), ctx.engine.channels(ctx.m)); await ctx.engine.deliver();
    const u = press(ctx, 0); u.update_id = 7; ctx.tg.updates.push(u, { update_id: 8, message: { text: '/start' } });
    assert.equal(await ctx.bot.pollOnce(), true);
    const poll = ctx.tg.calls.find(c => c.method === 'getUpdates');
    assert.deepEqual(poll.body.allowed_updates, ['callback_query']);
    assert.equal(ctx.bot.offset(TOKEN), 9);
    assert.equal(ctx.store.snapshot().incidents[0].acknowledged, 1);
    const failing = new TelegramBot(ctx.store, ctx.bot.notifications, { fetchImpl: async () => new Response('{"ok":false}', { status: 409 }) });
    await assert.rejects(failing.pollOnce(), e => e.status === 409 && !e.message.includes(TOKEN));
  } finally { ctx.close(); }
});
