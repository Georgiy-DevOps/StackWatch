import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.mjs';
import { sign, sanitizeTop } from '../lib/ingest.mjs';

test('sanitizeTop: только имя, числа в пределах, без мусора', () => {
  const out = sanitizeTop([{ pid: 10, name: 'srcds_linux', cpu: 180.5, rss_mb: 900, threads: 40, cmdline: '--rcon-password secret', top_threads: [{ name: 'MainThrd', cpu: 99.9 }, { name: '<x>', cpu: 'a' }] }, { pid: -1, name: '', cpu: 1 }]);
  assert.deepEqual(out, [{ pid: 10, name: 'srcds_linux', cpu: 180.5, rss_mb: 900, threads: 40, top_threads: [{ name: 'MainThrd', cpu: 99.9 }] }]);
  assert.equal(sanitizeTop('x'), null);
});

test('просадка тикрейта → снимок процессов хоста в тексте инцидента, кулдаун', async t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'sw-snap-'));
  const app = await createApp({ port: 0, host: '127.0.0.1', dataDir: dir, startEngine: false });
  t.after(async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); });
  const key = 'c'.repeat(64);
  const hostId = app.store.add({ name: 'game-host', kind: 'push', target: 'h', interval_seconds: 30, timeout_ms: 5000, environment: 'prod', enabled: true, push_key: key, cpu_warn: 95, ram_warn: 95, disk_warn: 95 });
  const body = JSON.stringify({ cpu: 22, ram: 40, disk: 30, top: [{ pid: 7, name: 'srcds_linux', cpu: 101.2, rss_mb: 1200, threads: 30, top_threads: [{ name: 'srcds_linux', cpu: 99.8 }] }, { pid: 9, name: 'backup', cpu: 60, rss_mb: 50, threads: 2 }] });
  const ts = String(Date.now());
  assert.equal((await fetch(`${app.origin}/api/ingest/${hostId}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': sign(key, hostId, ts, body) } })).status, 202);
  const game = { id: 'g1', name: 'cs2', kind: 'game', game: { tick_source: 'exporter', tick_warn: 60, host_monitor_id: hostId } };
  const result = { status: 'degraded', detail: '10/20 · de_dust2 · 48 tick · Тикрейт 48 < 60', metrics: { game: { tickrate: 48, players: 10 } } };
  app.engine.onResult(game, result);
  assert.match(result.detail, /top: srcds_linux 101\.2%, backup 60% · поток srcds_linux 99\.8% · CPU хоста 22%/);
  // Нормальный тикрейт — без снимка
  const ok = { detail: 'ok', metrics: { game: { tickrate: 64 } } };
  app.engine.onResult(game, ok); assert.equal(ok.detail, 'ok');
  // Повтор в пределах кулдауна — выжимка та же, новая запись не создаётся
  const again = { detail: 'x', metrics: { game: { tickrate: 40 } } };
  app.engine.onResult(game, again);
  assert.match(again.detail, /srcds_linux/);
  const list = app.store.db.prepare('SELECT count(*) n FROM perf_snapshots').get().n;
  assert.equal(list, 1);
  // Без связи с хостом — подсказка
  const lone = { detail: 'x', metrics: { game: { tickrate: 10 } } };
  app.engine.onResult({ ...game, id: 'g2', game: { tick_warn: 60 } }, lone);
  assert.match(lone.detail, /свяжите сервер/);
  const snaps = await (await fetch(`${app.origin}/api/monitors/${hostId}/snapshots`)).json();
  assert.deepEqual(snaps, []);
});
