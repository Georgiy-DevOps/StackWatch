import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.mjs';
import { validateMonitor } from '../lib/probe.mjs';
import { hostKeys } from '../lib/correlation.mjs';
import { telegramText } from '../lib/notifications.mjs';

const ch = [{ channel: 'webhook', destination: '' }];
const mk = (store, values) => { const id = store.add(validateMonitor({ failure_threshold: 1, recovery_threshold: 1, repeat_minutes: 5, ...values })); return store.get(id); };
const down = { healthy: false, status: 'down', latency: 0, detail: 'Connection failed', metrics: null, tls_days: null };
const up = { healthy: true, status: 'up', latency: 5, detail: 'OK', metrics: null, tls_days: null };
const events = store => store.db.prepare('SELECT payload FROM outbox ORDER BY rowid').all().map(r => JSON.parse(r.payload));

test('общий хост: второй сбой не алертит отдельно, а уходит одной сводкой к корню', () => {
  const store = new Store(':memory:');
  try {
    const t = Date.now();
    const a = mk(store, { name: 'game-eu-01 SSH', kind: 'tcp', target: '10.0.0.5', port: 22 });
    const b = mk(store, { name: 'EU-1 Survival', kind: 'game', target: '10.0.0.5', port: 27015 });
    const c = mk(store, { name: 'api', target: 'http://10.0.0.5:8080/health' });
    store.record(a, down, t, ch); store.record(b, down, t + 1000, ch); store.record(c, down, t + 2000, ch);
    assert.deepEqual(events(store).map(e => e.event), ['down']);
    store.flushCorrelated(t + 5000, ch); // ещё копим каскад
    assert.equal(events(store).length, 1);
    store.flushCorrelated(t + 20000, ch);
    const summary = events(store)[1];
    assert.equal(summary.event, 'correlated'); assert.equal(summary.monitor.id, a.id);
    assert.deepEqual(summary.related.map(r => r.name), ['EU-1 Survival', 'api']);
    assert.match(telegramText(summary), /Связанные сбои[\s\S]*EU-1 Survival[\s\S]*общий хост/);
    store.flushCorrelated(t + 40000, ch);
    assert.equal(events(store).length, 2, 'сводка не повторяется');
  } finally { store.close(); }
});

test('зависимость: работает без окна; принять корень = принять каскад; напоминает только корень', () => {
  const store = new Store(':memory:');
  try {
    store.correlation.windowMs = 0;
    const t = Date.now();
    const host = mk(store, { name: 'game-eu-01', kind: 'push' });
    const game = mk(store, { name: 'EU-1', kind: 'game', target: '10.9.9.9', depends_on: host.id });
    store.record(host, { ...down, detail: 'Агент молчит' }, t, ch);
    store.record(game, down, t + 600000, ch); // через 10 минут — окно не важно
    const [root, child] = store.snapshot().incidents.sort((x, y) => x.started_at - y.started_at);
    assert.equal(child.parent_id, root.id); assert.equal(child.correlation, 'dependency');
    store.remind(t + 3600000, ch);
    assert.ok(events(store).filter(e => e.event === 'reminder').every(e => e.incident_id === root.id));
    store.acknowledge(root.id, 'tg:1');
    assert.ok(store.snapshot().incidents.every(i => i.acknowledged === 1));
  } finally { store.close(); }
});

test('корень восстановился: в сообщении список связанных, ещё упавшие становятся самостоятельными', () => {
  const store = new Store(':memory:');
  try {
    const t = Date.now();
    const a = mk(store, { name: 'node-a', kind: 'tcp', target: 'node-a.lan', port: 22 });
    const b = mk(store, { name: 'node-a web', target: 'https://node-a.lan/' });
    store.record(a, down, t, ch); store.record(b, down, t + 1000, ch);
    store.flushCorrelated(t + 20000, ch);
    store.record(a, up, t + 30000, ch);
    const rec = events(store).find(e => e.event === 'recovered');
    assert.deepEqual(rec.related, [{ name: 'node-a web', status: 'down' }]);
    store.flushCorrelated(t + 31000, ch);
    const last = events(store).at(-1);
    assert.equal(last.event, 'down'); assert.equal(last.monitor.id, b.id);
    // Связанный, восстановившийся раньше корня, молчит
    const c = mk(store, { name: 'node-b', kind: 'tcp', target: 'node-b.lan', port: 22 });
    const d = mk(store, { name: 'node-b web', target: 'https://node-b.lan/' });
    store.record(c, down, t + 40000, ch); store.record(d, down, t + 41000, ch);
    const before = events(store).length;
    store.record(d, up, t + 42000, ch);
    store.flushCorrelated(t + 60000, ch);
    assert.equal(events(store).length, before);
  } finally { store.close(); }
});

test('массовый сбой: третье одновременное падение на разных хостах — в сводку; вне окна — отдельно', () => {
  const store = new Store(':memory:');
  try {
    const t = Date.now();
    const ms = ['a', 'b', 'c', 'd'].map(n => mk(store, { name: n, kind: 'tcp', target: `${n}.example.net`, port: 22 }));
    store.record(ms[0], down, t, ch); store.record(ms[1], down, t + 1000, ch); store.record(ms[2], down, t + 2000, ch);
    assert.deepEqual(events(store).map(e => e.event), ['down', 'down']);
    assert.equal(store.snapshot().incidents.find(i => i.monitor_id === ms[2].id).correlation, 'storm');
    store.record(ms[3], down, t + 10 * 60000, ch);
    assert.equal(events(store).at(-1).monitor.id, ms[3].id);
  } finally { store.close(); }
});

test('корень закрыт техработами/удалением — связанные получают свой алерт; depends_on без циклов', () => {
  const store = new Store(':memory:');
  try {
    const t = Date.now();
    const a = mk(store, { name: 'x', kind: 'tcp', target: 'x.lan', port: 22 });
    const b = mk(store, { name: 'x web', target: 'https://x.lan/' });
    store.record(a, down, t, ch); store.record(b, down, t + 1000, ch);
    store.remove(a.id);
    store.flushCorrelated(t + 2000, ch);
    assert.equal(events(store).at(-1).monitor.id, b.id);
    const p = mk(store, { name: 'p', kind: 'push' }), q = mk(store, { name: 'q', kind: 'push', depends_on: p.id });
    assert.throws(() => store.update(p.id, validateMonitor({ depends_on: q.id }, p)), /цикл/);
    assert.throws(() => store.update(p.id, validateMonitor({ depends_on: p.id }, p)), /сам от себя/);
    assert.throws(() => validateMonitor({ name: 'z', kind: 'push', depends_on: "x' OR 1=1" }), /Зависимость/);
    store.remove(p.id);
    assert.equal(store.get(q.id).depends_on, null, 'висячая зависимость снята');
  } finally { store.close(); }
});

test('hostKeys: нормализация, loopback и мусор от агента не связывают серверы', () => {
  assert.deepEqual([...hostKeys({ kind: 'http', target: 'https://Game.Example.COM./x' })], ['game.example.com']);
  assert.deepEqual([...hostKeys({ kind: 'http', target: 'http://127.0.0.1:1' })], []);
  assert.deepEqual([...hostKeys({ kind: 'push', target: 'Windows 11 · билд' }, { result: JSON.stringify({ metrics: { hostname: 'WIN-BUILD-01' } }) })], ['win-build-01']);
  assert.deepEqual([...hostKeys({ kind: 'push', target: '' }, { result: JSON.stringify({ metrics: { hostname: '<img src=x>' } }) })], []);
});
