import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.mjs';
import { Engine } from '../lib/engine.mjs';
import { validateMonitor } from '../lib/probe.mjs';
import { fitDisk, diskForecasts } from '../lib/forecast.mjs';
import { telegramText } from '../lib/notifications.mjs';

const H = 3600000;
const series = (n, fn, stepMs = 600000, t0 = 0) => Array.from({ length: n }, (_, i) => ({ ts: t0 + i * stepMs, used: fn(i) }));
// Пишем пакеты push-агента напрямую в историю проверок
function feed(store, m, now, hours, fn, stepMs = 600000) {
  const insert = store.db.prepare('INSERT INTO checks(monitor_id,ts,healthy,status,latency,detail,metrics) VALUES (?,?,1,?,0,?,?)');
  for (let t = now - hours * H, i = 0; t <= now; t += stepMs, i++) insert.run(m.id, t, 'up', 'OK', JSON.stringify({ cpu: 5, ram: 5, disk: 5, disks: fn(i) }));
}

test('fitDisk: рост 1%/ч от 70% — заполнится через ~30 ч, до порога 90% — через ~20 ч', () => {
  const f = fitDisk(series(37, i => 64 + i / 6)); // 6 часов, +1%/ч
  assert.equal(f.trend, 'growing'); assert.ok(Math.abs(f.slope_per_hour - 1) < 0.01); assert.ok(f.r2 > 0.99);
  assert.ok(Math.abs(f.eta_full_hours - 30) < 0.5); assert.ok(Math.abs(f.eta_warn_hours - 20) < 0.5);
});

test('fitDisk: стабильный диск, мало данных и уборка логов', () => {
  assert.equal(fitDisk(series(40, () => 55)).trend, 'stable');
  assert.equal(fitDisk(series(3, i => 50 + i)), null);
  assert.equal(fitDisk(series(8, i => 50 + i, 60000)).trend, 'unknown', 'меньше 2 часов');
  // Росло до 95%, потом очистка до 40% и медленный рост — прогноз только по хвосту после очистки
  const pts = [...series(20, i => 75 + i), ...series(20, i => 40 + i * 0.005, 600000, 20 * 600000)];
  const f = fitDisk(pts);
  assert.ok(Math.abs(f.used - 40.095) < 1e-9); assert.equal(f.trend, 'stable'); assert.equal(f.samples, 20);
});

test('прогноз по томам из истории push-агента и алерт с антиспамом 12 ч', () => {
  const store = new Store(':memory:');
  try {
    const now = Date.now(), m = store.get(store.add(validateMonitor({ name: 'win-build-01', kind: 'push' })));
    // C: растёт 2%/ч (с 60% до 84% за 12 ч), D: стабилен
    feed(store, m, now, 12, i => [{ mount: 'C:', used: 60 + i * 2 / 6, total_gb: 256 }, { mount: 'D:', used: 40, total_gb: 1000 }]);
    const vols = diskForecasts(store, m, now);
    assert.equal(vols[0].mount, 'C:'); assert.equal(vols[0].trend, 'growing'); assert.ok(vols[0].eta_full_hours < 9);
    assert.equal(vols.find(v => v.mount === 'D:').trend, 'stable');
    const engine = new Engine(store, { webhook: 'https://hooks.invalid/x' });
    engine.updateForecasts(now);
    let out = store.db.prepare("SELECT payload FROM outbox WHERE json_extract(payload,'$.event')='forecast'").all().map(r => JSON.parse(r.payload));
    assert.equal(out.length, 1); assert.equal(out[0].forecast.mount, 'C:'); assert.equal(out[0].incident_id, null);
    assert.match(telegramText(out[0]), /Прогноз: диск заполняется[\s\S]*Том C:/);
    assert.doesNotMatch(telegramText(out[0]), /Длительность/);
    engine.updateForecasts(now + H);
    out = store.db.prepare("SELECT 1 FROM outbox WHERE json_extract(payload,'$.event')='forecast'").all();
    assert.equal(out.length, 1, 'повтор не раньше чем через 12 ч');
    assert.equal(store.snapshot(now).monitors[0].forecast[0].mount, 'C:');
  } finally { store.close(); }
});

test('пауза оповещений и FORECAST_ALERT_HOURS=0 глушат прогноз, но в панели он есть', () => {
  const store = new Store(':memory:');
  try {
    const now = Date.now(), m = store.get(store.add(validateMonitor({ name: 'srv', kind: 'push' })));
    feed(store, m, now, 6, i => [{ mount: '/', used: 80 + i / 6 }]);
    store.mute(m.id, 60, now);
    new Engine(store, { webhook: 'https://hooks.invalid/x' }).updateForecasts(now);
    new Engine(store, { webhook: 'https://hooks.invalid/x', forecastAlertHours: 0 }).updateForecasts(now + 2 * H);
    assert.equal(store.db.prepare('SELECT COUNT(*) n FROM outbox').get().n, 0);
    assert.equal(store.snapshot(now).monitors[0].forecast[0].trend, 'growing');
  } finally { store.close(); }
});
