import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { validateGlobalWindows, setGlobalWindows, inMaintenance } from '../lib/maintenance.mjs';

test('валидация глобальных окон', () => {
  assert.throws(() => validateGlobalWindows([{ name: '', window: { mode: 'once', start_at: 1, end_at: 2 } }]), /название/);
  assert.throws(() => validateGlobalWindows([{ name: 'x', environments: ['<b>'], window: { mode: 'once', start_at: 1, end_at: 2 } }]), /окружения/);
  assert.throws(() => validateGlobalWindows([{ name: 'x', window: { mode: 'off' } }]), /расписание/);
  assert.throws(() => validateGlobalWindows('x'), /список/);
});

test('окно на окружение: только prod на техработах, инцидент закрыт как maintenance', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-gmaint-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, startEngine: false });
  t.after(async () => { setGlobalWindows([]); await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const base = { kind: 'http', target: 'https://example.com', interval_seconds: 60, timeout_ms: 5000, enabled: true };
  const prod = app.store.add({ ...base, name: 'prod', environment: 'prod' });
  const stage = app.store.add({ ...base, name: 'stage', environment: 'staging' });
  const now = Date.now();
  const r = await fetch(`${app.origin}/api/maintenance/windows`, { method: 'PUT', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ windows: [{ name: 'Ночной ребут', environments: ['prod'], window: { mode: 'once', start_at: now - 1000, end_at: now + 3600000 } }] }) });
  assert.equal(r.status, 200);
  assert.equal(inMaintenance(app.store.get(prod)), true);
  assert.equal(inMaintenance(app.store.get(stage)), false);
  const snap = app.store.snapshot();
  assert.equal(snap.monitors.find(m => m.id === prod).status, 'maintenance');
  const got = await (await fetch(`${app.origin}/api/maintenance/windows`)).json();
  assert.deepEqual(got.active, [prod]);
  // Снятие окна возвращает обычный режим
  await fetch(`${app.origin}/api/maintenance/windows`, { method: 'PUT', headers: { 'Content-Type': 'application/json', Origin: app.origin }, body: JSON.stringify({ windows: [] }) });
  assert.equal(inMaintenance(app.store.get(prod)), false);
});
