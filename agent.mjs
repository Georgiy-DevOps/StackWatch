// StackWatch agent: Linux и Windows, без npm-зависимостей, один файл (удобно копировать на хосты).
//
// Два режима:
//  - push (рекомендуется): агент сам отправляет подписанные метрики на сервер по HTTPS.
//    Входящих портов на хосте нет — как клиент игры, который сам ходит на мастер-сервер.
//    Нужны STACKWATCH_URL, MONITOR_ID и ключ (PUSH_KEY_FILE, $CREDENTIALS_DIRECTORY/push_key или PUSH_KEY).
//  - pull (совместимость): HTTP /health на AGENT_HOST:AGENT_PORT с Bearer AGENT_TOKEN.
import http from 'node:http';
import os from 'node:os';
import { existsSync, readFileSync, statfsSync } from 'node:fs';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { execFile } from 'node:child_process';
import path from 'node:path';

const VERSION = '2.2.0';
const round = n => Math.round(Math.min(100, Math.max(0, n)) * 10) / 10;
const digest = v => createHash('sha256').update(v).digest();
const diskPath = process.env.AGENT_DISK_PATH ?? path.parse(process.cwd()).root;

// Имена служб/юнитов из конфигурации. Строгий allowlist символов: они уходят в systemctl/PowerShell
// как данные (argv/env), но лишняя защита от инъекции не помешает.
const services = String(process.env.AGENT_SERVICES ?? '').split(',').map(s => s.trim()).filter(Boolean);
for (const s of services) if (!/^[\w.@:-]{1,128}$/.test(s)) { console.error(`Недопустимое имя службы: ${s}`); process.exit(1); }
if (services.length > 64) { console.error('AGENT_SERVICES: не больше 64 служб.'); process.exit(1); }

// execFile без shell: аргументы не интерпретируются оболочкой. Таймаут и лимит вывода — против зависаний.
const run = (file, args, env = {}) => new Promise(resolve => {
  execFile(file, args, { timeout: 15000, maxBuffer: 1 << 20, windowsHide: true, env: { ...process.env, ...env } }, (error, stdout) => resolve(error && !stdout ? null : String(stdout)));
});

// --- CPU: дельта счётчиков между сэмплами ---
const counters = () => os.cpus().reduce((a, c) => ({ idle: a.idle + c.times.idle, total: a.total + Object.values(c.times).reduce((x, y) => x + y, 0) }), { idle: 0, total: 0 });
let previous = counters();
function cpuSample() {
  const next = counters(), total = next.total - previous.total;
  const cpu = total > 0 ? 100 * (1 - (next.idle - previous.idle) / total) : 0;
  previous = next;
  return round(cpu);
}
function ramSample() {
  let available = os.freemem();
  if (process.platform === 'linux') {
    // MemAvailable учитывает кэш, который ядро отдаст по требованию; freemem() его не видит
    const match = readFileSync('/proc/meminfo', 'utf8').match(/^MemAvailable:\s+(\d+) kB/m);
    if (match) available = Number(match[1]) * 1024;
  }
  return round(100 * (1 - available / os.totalmem()));
}
function diskSample(p = diskPath) {
  const d = statfsSync(p);
  if (d.blocks <= 0) throw Error('Invalid filesystem size');
  return { used: round(100 * (1 - d.bavail / d.blocks)), total_gb: Math.round(d.blocks * d.bsize / 1e7) / 100 };
}

// --- Linux ---
const REAL_FS = new Set(['ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'zfs', 'f2fs', 'jfs', 'reiserfs', 'vfat', 'exfat', 'ntfs', 'ntfs3']);
async function linuxExtras() {
  const disks = [];
  const seen = new Set();
  for (const line of readFileSync('/proc/mounts', 'utf8').split('\n')) {
    const [dev, mount, fs, opts = ''] = line.split(' ');
    // read-only тома не заполняются — не даём им поднимать «худший диск»
    if (!REAL_FS.has(fs) || seen.has(dev) || mount?.startsWith('/snap/') || opts.split(',').includes('ro')) continue;
    seen.add(dev);
    try { disks.push({ mount: mount.replace(/\\040/g, ' '), ...diskSample(mount.replace(/\\040/g, ' ')) }); } catch { /* нет доступа к точке монтирования */ }
    if (disks.length >= 32) break;
  }
  const extras = { disks, load: os.loadavg().map(v => Math.round(v * 100) / 100), pending_reboot: existsSync('/run/reboot-required') };
  const failed = await run('systemctl', ['--failed', '--no-legend', '--plain', '--type=service']);
  if (failed !== null) extras.failed_units = failed.split('\n').map(l => l.trim().split(/\s+/)[0]).filter(Boolean).slice(0, 64);
  if (services.length) {
    const out = await run('systemctl', ['is-active', '--', ...services]);
    if (out !== null) { const st = out.trim().split('\n'); extras.services = services.map((name, i) => ({ name, status: st[i] || 'unknown' })); }
  }
  try { extras.os = readFileSync('/etc/os-release', 'utf8').match(/^PRETTY_NAME="?([^"\n]+)/m)?.[1]; } catch { /* нет os-release */ }
  return extras;
}

// --- Безопасность (Linux) ---
// Только чтение и только то, что доступно непривилегированному DynamicUser:
//  - /proc/net/tcp{,6}: порты на прослушке, доступные снаружи (не loopback);
//  - /etc/group: члены sudo/wheel/admin;
//  - journal (нужна группа systemd-journal, её даёт unit): неудачные входы SSH за интервал;
//  - systemctl is-active ufw: включён ли файрвол.
// Ничего не меняем и не выполняем по команде сервера: канал односторонний.
const LOOPBACK = new Set(['0100007F', '00000000000000000000000001000000', '0000000000000000FFFF00000100007F']);
function linuxListenPorts() {
  const set = new Set();
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let text; try { text = readFileSync(file, 'utf8'); } catch { continue; }
    for (const line of text.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols[3] !== '0A') continue; // 0A = LISTEN
      const [addr, port] = (cols[1] ?? '').split(':');
      if (!LOOPBACK.has(addr)) set.add(parseInt(port, 16));
    }
  }
  return [...set].filter(p => p > 0).sort((a, b) => a - b).slice(0, 128);
}
function linuxAdmins() {
  try {
    const members = new Set();
    for (const line of readFileSync('/etc/group', 'utf8').split('\n')) {
      const [name, , , list = ''] = line.split(':');
      if (['sudo', 'wheel', 'admin'].includes(name)) for (const u of list.split(',')) if (u.trim()) members.add(u.trim());
    }
    return [...members].sort();
  } catch { return null; }
}
async function linuxSecurity(windowSeconds) {
  const sec = { listen_ports: linuxListenPorts(), admins: linuxAdmins() };
  const fw = await run('systemctl', ['is-active', 'ufw']);
  sec.firewall = fw?.trim() === 'active' ? 'active' : fw === null ? 'unknown' : 'inactive';
  // _COMM — имя процесса; в OpenSSH 9.8+ проверку пароля делает sshd-session
  const log = await run('journalctl', ['--no-pager', '-q', '-o', 'cat', `--since=-${Math.max(10, windowSeconds)}s`, '_COMM=sshd', '_COMM=sshd-session']);
  if (log !== null) {
    const fails = log.split('\n').filter(l => /Failed (password|publickey)|Invalid user|authentication failure/.test(l));
    sec.auth_failed = fails.length;
    sec.failed_ips = [...new Set(fails.map(l => l.match(/from ([\da-fA-F.:]+) port/)?.[1]).filter(Boolean))].slice(0, 10);
  }
  return sec;
}

// --- Windows ---
// Скрипт статический; имена служб и интервал приходят через переменные окружения, а не склейкой строк,
// поэтому PowerShell-инъекция через конфигурацию невозможна. WMIC не используем: в Windows 11 24H2 его нет.
const PS_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$r = @{}
$r.disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 0 } | ForEach-Object {
  @{ mount = $_.DeviceID; used = [math]::Round(100 * (1 - $_.FreeSpace / $_.Size), 1); total_gb = [math]::Round($_.Size / 1GB, 2) } })
$r.os = (Get-CimInstance Win32_OperatingSystem).Caption
$names = @($env:SW_SERVICES -split ',' | Where-Object { $_ })
if ($names.Count) { $r.services = @($names | ForEach-Object { $s = Get-Service -Name $_ -ErrorAction SilentlyContinue; @{ name = $_; status = $(if ($s) { [string]$s.Status } else { 'NotFound' }) } }) }
$r.pending_reboot = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')
$since = (Get-Date).AddSeconds(-[int]$env:SW_WINDOW)
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1,2; StartTime = $since } -ErrorAction SilentlyContinue
if ($?) { $r.event_errors = @($ev).Count } elseif ($Error[0].FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $r.event_errors = 0 }
# Безопасность: только чтение. Журнал Security доступен LOCAL SERVICE через группу Event Log Readers (её добавляет установщик).
$sec = @{}
$sec.listen_ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notin @('127.0.0.1', '::1') } | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
$sec.admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
if ($fw.Count) { $sec.firewall = $(if (@($fw | Where-Object { -not $_.Enabled }).Count) { 'inactive' } else { 'active' }) }
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($mp) { $sec.defender = $(if ($mp.RealTimeProtectionEnabled) { 'on' } else { 'off' }) }
try {
  # 4625 — неудачный вход; Properties[10] = LogonType (10 — RDP), Properties[19] = IP
  $fails = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction Stop)
  $sec.auth_failed = $fails.Count
  $sec.rdp_failed = @($fails | Where-Object { $_.Properties[10].Value -eq 10 }).Count
  $sec.failed_ips = @($fails | ForEach-Object { [string]$_.Properties[19].Value } | Where-Object { $_ -and $_ -ne '-' } | Select-Object -Unique -First 10)
} catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $sec.auth_failed = 0; $sec.rdp_failed = 0; $sec.failed_ips = @() } }
$r.security = $sec
$r | ConvertTo-Json -Depth 4 -Compress
`;
async function windowsExtras(windowSeconds) {
  const out = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_SCRIPT], { SW_SERVICES: services.join(','), SW_WINDOW: String(windowSeconds) });
  if (!out) return {};
  try {
    const data = JSON.parse(out.trim());
    // ConvertTo-Json превращает массив из одного элемента в объект — нормализуем
    for (const k of ['disks', 'services']) if (data[k] && !Array.isArray(data[k])) data[k] = [data[k]];
    for (const k of ['listen_ports', 'admins', 'failed_ips']) if (data.security && data.security[k] !== undefined && !Array.isArray(data.security[k])) data.security[k] = [data.security[k]];
    return data;
  } catch { return {}; }
}

// --- Данные для Gate ---
// Отпечаток Ed25519-ключа SSH-сервера в формате OpenSSH (SHA256:base64 без '='), как `ssh-keygen -lf`.
// Публичный ключ читается из файла; приватный ключ агент не трогает.
function sshFingerprint() {
  const files = process.env.AGENT_SSH_HOSTKEY ? [process.env.AGENT_SSH_HOSTKEY]
    : process.platform === 'win32' ? [path.join(process.env.ProgramData ?? 'C:\\ProgramData', 'ssh', 'ssh_host_ed25519_key.pub')]
    : ['/etc/ssh/ssh_host_ed25519_key.pub'];
  for (const f of files) {
    try {
      const [type, b64] = readFileSync(f, 'utf8').trim().split(/\s+/);
      if (type !== 'ssh-ed25519' || !/^[A-Za-z0-9+/]+=*$/.test(b64 ?? '')) continue;
      return 'SHA256:' + createHash('sha256').update(Buffer.from(b64, 'base64')).digest('base64').replace(/=+$/, '');
    } catch { /* файла нет — SSH-сервера нет */ }
  }
  return null;
}
// Где слушает RDP 3389: none | loopback | public. Нужен Gate (рабочий стол через SSH-туннель)
// и для тревоги, если xrdp случайно открыт наружу.
function linuxRdp() {
  let loop = false, pub = false;
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let text; try { text = readFileSync(file, 'utf8'); } catch { continue; }
    for (const line of text.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols[3] !== '0A') continue;
      const [addr, port] = (cols[1] ?? '').split(':');
      if (parseInt(port, 16) !== 3389) continue;
      if (LOOPBACK.has(addr)) loop = true; else pub = true;
    }
  }
  return pub ? 'public' : loop ? 'loopback' : 'none';
}
function gateInfo(extras) {
  const rdp = process.platform === 'linux' ? linuxRdp()
    : process.platform === 'win32' ? (extras.security?.listen_ports?.includes(3389) ? 'public' : 'none') : null;
  const ssh = sshFingerprint();
  return ssh || rdp ? { ssh_fingerprint: ssh, rdp } : null;
}

async function collect(windowSeconds = 60) {
  const base = { cpu: cpuSample(), ram: ramSample(), hostname: os.hostname(), platform: process.platform, uptime_seconds: Math.floor(os.uptime()), agent_version: VERSION, sampled_at: new Date().toISOString() };
  const extras = process.platform === 'linux' ? await linuxExtras() : process.platform === 'win32' ? await windowsExtras(windowSeconds) : {};
  // AGENT_SECURITY=0 отключает security-телеметрию (например, если журнал читать нельзя по политике)
  if (process.platform === 'linux' && process.env.AGENT_SECURITY !== '0') extras.security = await linuxSecurity(windowSeconds);
  if (process.env.AGENT_SECURITY === '0') delete extras.security;
  // disk = самый заполненный том: алерт должен сработать, даже если забит не системный диск
  if (process.env.AGENT_GATE !== '0') { const g = gateInfo(extras); if (g) extras.gate = g; }
  const disk = extras.disks?.length ? Math.max(...extras.disks.map(d => d.used)) : diskSample().used;
  return { ...base, disk, ...extras };
}

// ================= push =================
function pushKey() {
  const file = process.env.PUSH_KEY_FILE || (process.env.CREDENTIALS_DIRECTORY ? path.join(process.env.CREDENTIALS_DIRECTORY, 'push_key') : '');
  const key = (file ? readFileSync(file, 'utf8') : process.env.PUSH_KEY ?? '').trim();
  if (!/^[a-f\d]{64}$/.test(key)) { console.error('Ключ push-агента должен быть 64 hex-символа (выдаётся панелью при создании проверки).'); process.exit(1); }
  return key;
}

// ================= runbooks =================
// Локальный allowlist: {"restart-nginx": {"restart": "nginx.service"}}. Хаб присылает только имя;
// юнит знает лишь этот файл. Включается явно AGENT_RUNBOOKS=1 (установщик: --runbooks).
const RB_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const RB_UNIT = process.platform === 'win32' ? /^[A-Za-z0-9_.-]{1,64}$/ : /^[A-Za-z0-9@._-]{1,128}\.service$/;
function loadRunbooks() {
  if (process.env.AGENT_RUNBOOKS !== '1') return new Map();
  const file = process.env.AGENT_RUNBOOKS_FILE || (process.env.CREDENTIALS_DIRECTORY ? path.join(process.env.CREDENTIALS_DIRECTORY, 'runbooks') : '');
  try {
    const raw = JSON.parse(readFileSync(file, 'utf8')), out = new Map();
    for (const [name, rb] of Object.entries(raw ?? {})) if (RB_NAME.test(name) && typeof rb?.restart === 'string' && RB_UNIT.test(rb.restart)) out.set(name, rb.restart);
    return out;
  } catch (e) { console.error(`Runbooks: не удалось прочитать allowlist (${e.code ?? e.message}).`); return new Map(); }
}
const runbookAllow = loadRunbooks(), runbookDone = new Set(), runbookResults = [];
function runbookCommand(c, key, id) {
  // Подпись ключом хоста, свежесть 120 с, одноразовость и наличие в локальном allowlist
  if (!c || !/^[a-f\d-]{36}$/.test(String(c.id)) || !RB_NAME.test(String(c.runbook)) || !Number.isSafeInteger(c.issued_at) || !/^[a-f\d]{64}$/.test(String(c.sig))) return;
  if (runbookDone.has(c.id) || Math.abs(Date.now() - c.issued_at) > 120000) return;
  const expected = createHmac('sha256', key).update(`cmd-v1:${id}:${c.id}:${c.runbook}:${c.issued_at}`).digest();
  if (!timingSafeEqual(expected, Buffer.from(c.sig, 'hex'))) { console.error('Runbooks: команда с неверной подписью отброшена.'); return; }
  runbookDone.add(c.id); if (runbookDone.size > 200) runbookDone.delete(runbookDone.values().next().value);
  const unit = runbookAllow.get(c.runbook);
  if (!unit) { runbookResults.push({ id: c.id, ok: false, code: null, detail: 'Нет в локальном allowlist хоста' }); return; }
  console.log(`Runbooks: ${c.runbook} → перезапуск ${unit}`);
  // Без shell: имя юнита — отдельный аргумент; на Windows — через переменную окружения
  const [file, args, env] = process.platform === 'win32'
    ? ['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Restart-Service -Name $env:SW_RB_UNIT -ErrorAction Stop'], { ...process.env, SW_RB_UNIT: unit }]
    : ['systemctl', ['restart', '--no-ask-password', '--', unit], process.env];
  execFile(file, args, { timeout: 60000, env, windowsHide: true }, (err, _out, stderr) => {
    runbookResults.push({ id: c.id, ok: !err, code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, detail: err ? String(stderr || err.message).slice(0, 200) : `${unit} перезапущен` });
    if (runbookResults.length > 10) runbookResults.shift();
  });
}

async function startPush() {
  const base = new URL(process.env.STACKWATCH_URL);
  const loopback = ['127.0.0.1', '[::1]', 'localhost'].includes(base.hostname);
  // Ключ не подписывает транспорт: без TLS метрики видны на маршруте. Разрешаем http только на loopback.
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) { console.error('STACKWATCH_URL должен быть https:// (http допустим только для 127.0.0.1).'); process.exit(1); }
  const id = String(process.env.MONITOR_ID ?? '');
  if (!/^[a-f\d-]{36}$/.test(id)) { console.error('MONITOR_ID: UUID проверки из панели.'); process.exit(1); }
  const key = pushKey();
  let interval = Math.max(10, Math.min(3600, Number(process.env.PUSH_INTERVAL) || 30));
  const target = new URL(`/api/ingest/${id}`, base.origin);
  let lastTs = 0, timer, stopping = false, failures = 0;

  async function tick() {
    try {
      // Объявляем имена runbooks (не юниты) и отдаём итоги выполненных команд
      const results = runbookResults.slice(); // удаляем из очереди только после успешной отправки
      const body = JSON.stringify({ ...(await collect(interval)), ...(runbookAllow.size ? { runbooks: [...runbookAllow.keys()] } : {}), ...(results.length ? { runbook_results: results } : {}) });
      // Строго растущий timestamp: сервер отбрасывает повторы и пакеты «из прошлого»
      const ts = String(Math.max(Date.now(), lastTs + 1)); lastTs = Number(ts);
      const hash = createHash('sha256').update(body).digest('hex');
      const signature = createHmac('sha256', key).update(`v1:${id}:${ts}:${hash}`).digest('hex');
      const res = await fetch(target, { method: 'POST', body, redirect: 'error', signal: AbortSignal.timeout(10000), headers: { 'Content-Type': 'application/json', 'User-Agent': `StackWatch-Agent/${VERSION}`, 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': signature } });
      if (res.ok) {
        const reply = await res.json().catch(() => ({}));
        // Интервал задаёт сервер (в пределах), чтобы менять его из панели без захода на хост
        if (Number.isInteger(reply.interval_seconds)) interval = Math.max(10, Math.min(3600, reply.interval_seconds));
        runbookResults.splice(0, results.length);
        if (reply.command) runbookCommand(reply.command, key, id);
        if (failures) console.log('Связь с сервером восстановлена.');
        failures = 0;
      } else {
        failures++;
        console.error(`Сервер ответил ${res.status}: ${(await res.text()).slice(0, 200)}`);
      }
    } catch (e) { failures++; console.error(`Отправка не удалась: ${e.message}`); }
    // Экспоненциальная пауза при ошибках (максимум 5 минут), чтобы не долбить упавший сервер
    const delay = failures ? Math.min(300, interval * 2 ** Math.min(failures - 1, 4)) : interval;
    if (!stopping) timer = setTimeout(tick, delay * 1000);
  }
  console.log(`StackWatch agent ${VERSION} (push) → ${target.origin}, каждые ${interval} с`);
  cpuSample(); // первый замер — базовая точка для дельты CPU
  timer = setTimeout(tick, 2000);
  for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { stopping = true; clearTimeout(timer); process.exit(0); });
}

// ================= pull (совместимость) =================
function startPull() {
  const token = process.env.AGENT_TOKEN ?? '';
  if (token.length < 24) { console.error('Set AGENT_TOKEN to a random string of at least 24 characters.'); process.exit(1); }
  const host = process.env.AGENT_HOST ?? '127.0.0.1';
  const port = Number(process.env.AGENT_PORT ?? 9109);
  let metrics = null, sampleError = false;
  const sample = () => {
    try { metrics = { cpu: cpuSample(), ram: ramSample(), disk: diskSample().used, hostname: os.hostname(), platform: process.platform, uptime_seconds: Math.floor(os.uptime()), disk_path: diskPath, sampled_at: new Date().toISOString() }; sampleError = false; }
    catch { sampleError = true; }
  };
  const timer = setInterval(sample, 2000);
  const server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store');
    if (!timingSafeEqual(digest(req.headers.authorization ?? ''), digest(`Bearer ${token}`))) { res.writeHead(401); res.end('{"error":"Unauthorized"}'); return; }
    if (req.method !== 'GET' || req.url !== '/health') { res.writeHead(404); res.end('{"error":"Not found"}'); return; }
    if (!metrics || sampleError || Date.now() - Date.parse(metrics.sampled_at) > 10000) { res.writeHead(503); res.end('{"error":"Metrics unavailable"}'); return; }
    res.end(JSON.stringify(metrics));
  });
  server.requestTimeout = 5000; server.headersTimeout = 5000;
  server.listen(port, host, () => console.log(`StackWatch agent listening on ${host}:${port}; disk: ${diskPath}`));
  server.on('error', e => { console.error(e.message); clearInterval(timer); process.exit(1); });
  for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { clearInterval(timer); server.close(() => process.exit(0)); });
}

if (process.argv.includes('--collect-once')) {
  // Диагностика на хосте: что именно агент отправит (ключ не нужен)
  cpuSample(); setTimeout(async () => { console.log(JSON.stringify(await collect(), null, 2)); process.exit(0); }, 1000);
} else if (process.env.STACKWATCH_URL) startPush();
else startPull();
