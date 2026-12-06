#!/usr/bin/env node
// Нагрузочный тест приёма push-агентов (POST /api/ingest/:id) на node:sqlite.
//
// Модель — как сервер матчмейкинга под наплывом игроков: N агентов, каждый шлёт подписанный
// пакет раз в interval секунд, равномерно размазанно по времени (open loop: генератор не ждёт
// ответов, поэтому медленный хаб не «замедляет» нагрузку и узкое место видно честно).
//
// Хаб запускается отдельным процессом (bench/hub.mjs), генератор не делит с ним event loop.
// Снимаем: задержки p50/p95/p99, коды ответов, фактический RPS, CPU и RSS процесса хаба,
// здоровье движка (/healthz) и рост базы.
//
//   node bench/ingest-load.mjs --agents 250,500,1000,2000 --interval 30 --duration 60
//   node bench/ingest-load.mjs --agents 2000 --interval 10 --payload heavy --json out.json
//
// Только для стенда: ключи генерируются на лету, хаб слушает 127.0.0.1 и удаляет базу при выходе.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { sign } from '../lib/ingest.mjs';

const { values: opt } = parseArgs({ options: {
  agents: { type: 'string', default: '50,100,250,500,1000' }, // > 100 — сверх лимита продукта
  interval: { type: 'string', default: '30' },     // интервал агента, с (в проде по умолчанию 30)
  duration: { type: 'string', default: '60' },     // длительность ступени, с
  payload: { type: 'string', default: 'typical' }, // typical | heavy
  conns: { type: 'string', default: '256' },       // keep-alive соединений к хабу
  inflight: { type: 'string', default: '4000' },   // предел одновременных запросов генератора
  json: { type: 'string' },
  profile: { type: 'boolean', default: false }     // --cpu-prof для хаба (файл .cpuprofile в cwd)
} });
const stages = opt.agents.split(',').map(Number).filter(n => Number.isInteger(n) && n > 0).sort((a, b) => a - b);
const interval = Number(opt.interval), duration = Number(opt.duration), maxInflight = Number(opt.inflight);
if (!stages.length || !(interval >= 10) || !(duration >= 5)) throw Error('Нужны --agents N[,N…], --interval >= 10 (минимум хаба), --duration >= 5');

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const accessKey = randomBytes(24).toString('hex'), healthToken = randomBytes(24).toString('hex');
const agent = new http.Agent({ keepAlive: true, maxSockets: Number(opt.conns) });

// ── Хаб ─────────────────────────────────────────────
const hub = spawn(process.execPath, [...(opt.profile ? ['--cpu-prof'] : []), path.join(root, 'bench', 'hub.mjs')], {
  env: { ...process.env, BENCH_ACCESS_KEY: accessKey, BENCH_HEALTH_TOKEN: healthToken, BENCH_UNCAPPED: stages.at(-1) > 100 ? '1' : '0' }, stdio: ['ignore', 'pipe', 'inherit']
});
const ready = await new Promise((resolve, reject) => {
  let buf = '';
  hub.stdout.on('data', d => { buf += d; const m = /READY (\S+) (\d+) (\S+)/.exec(buf); if (m) resolve({ origin: m[1], pid: Number(m[2]), dir: m[3] }); });
  hub.once('exit', code => reject(Error(`хаб завершился с кодом ${code}`)));
});
const { origin } = ready, url = new URL(origin);
const stop = async () => { hub.kill('SIGTERM'); await new Promise(r => hub.once('exit', r)); };
process.on('SIGINT', async () => { await stop(); process.exit(130); });

function request(method, pathname, { body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: url.hostname, port: url.port, method, path: pathname, agent, headers: { Host: url.host, ...headers, ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {}) } }, res => {
      const chunks = []; res.on('data', c => chunks.push(c)); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString() }));
    });
    req.setTimeout(30000, () => req.destroy(Error('timeout')));
    req.on('error', reject); req.end(body);
  });
}

// ── Подготовка: вход и создание хостов через обычный API ──
const login = await request('POST', '/api/login', { body: JSON.stringify({ key: accessKey }), headers: { 'Content-Type': 'application/json', Origin: origin } });
if (login.status !== 200) throw Error(`вход: ${login.status}`);
const cookie = login.headers['set-cookie'][0].split(';')[0];
const admin = { 'Content-Type': 'application/json', Origin: origin, Cookie: cookie };
const monitors = [];
async function ensureMonitors(n) {
  const todo = n - monitors.length; let next = monitors.length;
  await Promise.all(Array.from({ length: Math.min(16, todo) }, async () => {
    while (next < n) {
      const i = next++;
      // Повтор при сетевой ошибке: keep-alive сокет мог закрыться сервером под нагрузкой
      const create = () => request('POST', '/api/monitors', { headers: admin, body: JSON.stringify({ name: `load-${String(i).padStart(5, '0')}`, kind: 'push', interval_seconds: interval, environment: ['prod', 'staging', 'dev'][i % 3] }) });
      const r = await create().catch(() => new Promise(res => setTimeout(res, 500)).then(create));
      if (r.status !== 201) throw Error(`создание хоста: ${r.status} ${r.text}`);
      const { id, push_key } = JSON.parse(r.text);
      monitors[i] = { id, key: push_key, i, last: 0 };
    }
  }));
}

// ── Пакет агента ────────────────────────────────────
const hex = n => randomBytes(n).toString('hex');
function payload(m, seq) {
  const jitter = (seq * 7 + m.i) % 20;
  const base = {
    cpu: 5 + jitter, ram: 30 + jitter, disk: 40 + (m.i % 30), platform: 'linux', hostname: `load-${m.i}`, os: 'Ubuntu 24.04.1 LTS', agent_version: '2.3.0',
    uptime_seconds: 86400 + seq * interval, load: [0.4, 0.3, 0.2],
    disks: [{ mount: '/', used: 40 + (m.i % 30), total_gb: 80 }, { mount: '/var/lib', used: 55, total_gb: 200 }, { mount: '/boot', used: 20, total_gb: 1 }],
    services: ['ssh', 'nginx', 'postgresql', 'docker', 'cron', 'ufw', 'systemd-journald', 'gameserver'].map(name => ({ name, status: 'active' })),
    security: { auth_failed: jitter, failed_ips: ['203.0.113.24'], listen_ports: [22, 80, 443, 27015], admins: ['ubuntu'], firewall: 'active' },
    top: [{ pid: 1201, name: 'gameserver', cpu: 35.5, rss_mb: 2048, threads: 48 }, { pid: 900, name: 'postgres', cpu: 4.2, rss_mb: 512, threads: 12 }],
    security_updates: 0, gate: { rdp: 'none' }
  };
  if (opt.payload !== 'heavy') return base;
  // Тяжёлый профиль: журнал (AGENT_LOGS=1) и отпечатки файлов (FIM)
  const now = Date.now();
  return { ...base,
    logs: Array.from({ length: 20 }, (_, k) => ({ ts: now - k * 1000, priority: 4, unit: 'nginx.service', message: `upstream timed out (110: Connection timed out) while reading response header from upstream, client: 198.51.100.${k}, request: "GET /api/v1/match/${seq}-${k} HTTP/1.1"` })),
    fim: { entries: Array.from({ length: 100 }, (_, k) => [`/etc/stackwatch/file-${k}.conf`, `h:${hex(16)}`]), gaps: [], source: 'agent' } };
}

// ── Метрики процесса хаба (Linux /proc) ─────────────
const tick = 100; // CLK_TCK на Linux почти всегда 100
function hubCpu() { try { const f = readFileSync(`/proc/${ready.pid}/stat`, 'utf8').split(') ')[1].split(' '); return (Number(f[11]) + Number(f[12])) / tick; } catch { return null; } }
function hubRss() { try { return Number(/VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${ready.pid}/status`, 'utf8'))[1]) / 1024; } catch { return null; } }
function dbSize() { let s = 0; for (const f of ['pulsewatch.sqlite', 'pulsewatch.sqlite-wal']) try { s += statSync(path.join(ready.dir, f)).size; } catch { /* нет файла */ } return s / 1048576; }
const pct = (arr, p) => arr.length ? arr[Math.min(arr.length - 1, Math.floor(arr.length * p))] : null;

// ── Ступень нагрузки ────────────────────────────────
async function stage(n) {
  await ensureMonitors(n);
  // Фон: CPU хаба без приёма пакетов (движок, техработы, напоминания) — 5 с тишины
  await new Promise(r => setTimeout(r, 1000));
  const idle0 = hubCpu(), idleT = performance.now();
  await new Promise(r => setTimeout(r, 5000));
  const idleCpu = idle0 === null ? null : (hubCpu() - idle0) / ((performance.now() - idleT) / 1000) * 100;
  const lat = [], codes = {}; let sent = 0, inflight = 0, dropped = 0, netErrors = 0, seq = 0; const errKinds = {};
  const health = { samples: 0, ok: 0, maxOverdue: 0 };
  const cpu0 = hubCpu(), t0 = performance.now(); let rssMax = 0;
  const period = interval * 1000, end = t0 + duration * 1000;
  // Расписание: агент i шлёт в t0 + offset_i + k*period, offset размазан по интервалу
  const next = monitors.slice(0, n).map((m, i) => ({ m, at: t0 + (i / n) * period }));
  let cursor = 0;
  const send = async m => {
    const ts = Math.max(Date.now(), m.last + 5000); m.last = ts;
    const body = JSON.stringify(payload(m, seq++)), tsS = String(ts);
    inflight++; sent++;
    const s = performance.now();
    try {
      const r = await request('POST', `/api/ingest/${m.id}`, { body, headers: { 'Content-Type': 'application/json', 'X-StackWatch-Timestamp': tsS, 'X-StackWatch-Signature': sign(m.key, m.id, tsS, body) } });
      lat.push(performance.now() - s); codes[r.status] = (codes[r.status] ?? 0) + 1;
    } catch (e) { netErrors++; errKinds[e.code ?? e.message] = (errKinds[e.code ?? e.message] ?? 0) + 1; } finally { inflight--; }
  };
  // RSS — раз в секунду; /healthz — раз в 5 с (сам по себе он O(N), чаще — уже лишняя нагрузка)
  let tickN = 0;
  const sampler = setInterval(async () => {
    rssMax = Math.max(rssMax, hubRss() ?? 0);
    if (tickN++ % 5) return;
    try { const r = await request('GET', '/healthz', { headers: { Authorization: `Bearer ${healthToken}` } }); const j = JSON.parse(r.text); health.samples++; if (r.status === 200) health.ok++; health.maxOverdue = Math.max(health.maxOverdue, j.overdue ?? 0); } catch { health.samples++; }
  }, 1000);
  // Диспетчер: каждые 2 мс отправляет всё, чему пора (агенты отсортированы по времени)
  await new Promise(resolve => {
    const loop = () => {
      const now = performance.now();
      if (now >= end) return resolve();
      for (let k = 0; k < n; k++) {
        const e = next[cursor];
        if (e.at > now) break;
        if (inflight >= maxInflight) dropped++; else send(e.m);
        e.at += period; cursor = (cursor + 1) % n;
      }
      setTimeout(loop, 2);
    };
    loop();
  });
  while (inflight > 0) await new Promise(r => setTimeout(r, 20));
  clearInterval(sampler);
  const wall = (performance.now() - t0) / 1000, cpu1 = hubCpu();
  lat.sort((a, b) => a - b);
  const r1 = v => v === null ? null : Math.round(v * 10) / 10;
  return {
    agents: n, interval_s: interval, target_rps: r1(n / interval), achieved_rps: r1((codes[202] ?? 0) / wall), sent, codes, net_errors: netErrors, error_kinds: errKinds, dropped,
    p50_ms: r1(pct(lat, 0.5)), p95_ms: r1(pct(lat, 0.95)), p99_ms: r1(pct(lat, 0.99)), max_ms: r1(lat.at(-1) ?? null),
    hub_idle_cpu_pct: r1(idleCpu), hub_cpu_pct: cpu0 === null ? null : r1((cpu1 - cpu0) / wall * 100), hub_rss_mb: r1(rssMax), db_mb: r1(dbSize()),
    healthz_ok: `${health.ok}/${health.samples}`, max_overdue: health.maxOverdue
  };
}

const results = [];
console.log(`Хаб ${origin} (pid ${ready.pid}), Node ${process.version}, ${os.cpus().length} CPU, payload=${opt.payload}, interval=${interval}s, ступень ${duration}s`);
try {
  for (const n of stages) {
    const r = await stage(n); results.push(r);
    console.log(`${String(n).padStart(6)} агентов | цель ${r.target_rps} rps, принято ${r.achieved_rps} rps | p50 ${r.p50_ms} p95 ${r.p95_ms} p99 ${r.p99_ms} max ${r.max_ms} мс | коды ${JSON.stringify(r.codes)} ошибки ${r.net_errors}${r.net_errors ? ' ' + JSON.stringify(r.error_kinds) : ''} сброшено ${r.dropped} | CPU хаба ${r.hub_cpu_pct}% (фон ${r.hub_idle_cpu_pct}%) RSS ${r.hub_rss_mb} МБ | база ${r.db_mb} МБ | /healthz ${r.healthz_ok}`);
  }
} finally {
  await stop();
  agent.destroy();
}
console.table(results.map(({ codes, error_kinds, ...r }) => ({ ...r, non202: Object.entries(codes).filter(([c]) => c !== '202').map(([c, v]) => `${c}:${v}`).join(' ') || '-' })));
if (opt.json) writeFileSync(opt.json, JSON.stringify({ node: process.version, cpus: os.cpus().length, cpu_model: os.cpus()[0]?.model, payload: opt.payload, interval, duration, results }, null, 2));
