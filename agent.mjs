// StackWatch agent: Linux и Windows, без npm-зависимостей, один файл (удобно копировать на хосты).
//
// Два режима:
//  - push (рекомендуется): агент сам отправляет подписанные метрики на сервер по HTTPS.
//    Входящих портов на хосте нет — как клиент игры, который сам ходит на мастер-сервер.
//    Нужны STACKWATCH_URL, MONITOR_ID и ключ (PUSH_KEY_FILE, $CREDENTIALS_DIRECTORY/push_key или PUSH_KEY).
//  - pull (совместимость): HTTP /health на AGENT_HOST:AGENT_PORT с Bearer AGENT_TOKEN.
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import { existsSync, readFileSync, readdirSync, statSync, statfsSync, writeFileSync, renameSync, copyFileSync, rmSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { createHash, createHmac, timingSafeEqual, createPublicKey, verify as verifySig } from 'node:crypto';
import { execFile } from 'node:child_process';
import path from 'node:path';

const VERSION = '2.5.0';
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
// --- Снимок процессов (top) для разбора просадок тикрейта ---
// Только имя процесса (comm, 15 символов) — без командной строки: в аргументах бывают пароли.
// CPU% считается по дельте utime+stime между отправками; 100% = одно ядро целиком.
// Для самого тяжёлого процесса — топ потоков: у игрового сервера главный поток в 100% при
// общих 15% CPU означает «тик упёрся в одно ядро» — общая загрузка такое прячет.
const CLK_TCK = 100;
let procPrev = new Map(), procPrevAt = 0, threadPrev = new Map();
function procStat(file) {
  const raw = readFileSync(file, 'utf8'), r = raw.lastIndexOf(')');
  const f = raw.slice(r + 2).split(' ');
  return { name: raw.slice(raw.indexOf('(') + 1, r).slice(0, 32), ticks: Number(f[11]) + Number(f[12]), threads: Number(f[17]), rss: Number(f[21]) };
}
function linuxTop(limit = 8) {
  const now = Date.now(), elapsed = (now - procPrevAt) / 1000, next = new Map(), rows = [];
  for (const pid of readdirSync('/proc')) {
    if (!/^\d+$/.test(pid)) continue;
    try { const s = procStat(`/proc/${pid}/stat`); next.set(pid, s.ticks); const prev = procPrev.get(pid); if (prev !== undefined && elapsed > 0) rows.push({ pid: Number(pid), name: s.name, cpu: Math.round(((s.ticks - prev) / CLK_TCK / elapsed) * 1000) / 10, rss_mb: Math.round(s.rss * 4096 / 1048576), threads: s.threads }); } catch { /* процесс завершился */ }
  }
  procPrev = next; procPrevAt = now;
  const top = rows.sort((a, b) => b.cpu - a.cpu).slice(0, limit);
  if (top[0] && elapsed > 0) {
    const tNext = new Map(), threads = [];
    try {
      for (const tid of readdirSync(`/proc/${top[0].pid}/task`).slice(0, 512)) {
        try { const s = procStat(`/proc/${top[0].pid}/task/${tid}/stat`); const key = `${top[0].pid}/${tid}`; tNext.set(key, s.ticks); const prev = threadPrev.get(key); if (prev !== undefined) threads.push({ name: s.name, cpu: Math.round(((s.ticks - prev) / CLK_TCK / elapsed) * 1000) / 10 }); } catch { /* поток завершился */ }
      }
    } catch { /* нет доступа */ }
    threadPrev = tNext;
    top[0].top_threads = threads.sort((a, b) => b.cpu - a.cpu).slice(0, 5);
  }
  return top;
}

// --- Журнал (warning и выше) для поиска в карточке хоста. Включается AGENT_LOGS=1 ---
// Секреты маскируются здесь и ещё раз на хабе; командные строки процессов не собираются.
const LOG_PRIORITY = /^[0-7]$/.test(process.env.AGENT_LOGS_PRIORITY ?? '') ? process.env.AGENT_LOGS_PRIORITY : '4';
const redactLog = s => String(s)
  .replace(/(authorization:\s*(?:bearer|basic)\s+)\S+/gi, '$1<redacted>')
  .replace(/\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)(\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi, '$1$2<redacted>')
  .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, '<private-key>');
let logCursor = null;
async function linuxLogs(windowSeconds) {
  const out = await run('journalctl', ['--no-pager', '-q', '-o', 'json', '-p', LOG_PRIORITY, '-n', '400', logCursor ? `--after-cursor=${logCursor}` : `--since=-${Math.max(10, windowSeconds)}s`]);
  if (out === null) return null;
  const rows = [];
  for (const line of out.split('\n')) {
    if (!line) continue;
    try {
      const e = JSON.parse(line); logCursor = e.__CURSOR ?? logCursor;
      if (typeof e.MESSAGE !== 'string') continue; // бинарные сообщения пропускаем
      rows.push({ ts: Math.floor(Number(e.__REALTIME_TIMESTAMP) / 1000), priority: Number(e.PRIORITY ?? 4), unit: String(e._SYSTEMD_UNIT ?? e.SYSLOG_IDENTIFIER ?? '').slice(0, 64), message: redactLog(e.MESSAGE).slice(0, 300) });
    } catch { /* битая строка */ }
  }
  return { logs: rows.slice(-40), logs_dropped: Math.max(0, rows.length - 40) };
}
const PS_LOGS = `$since = (Get-Date).AddSeconds(-[int]$env:SW_WINDOW)
@(Get-WinEvent -FilterHashtable @{ LogName = 'System','Application'; Level = 1,2,3; StartTime = $since } -MaxEvents 40 -ErrorAction SilentlyContinue | ForEach-Object { @{ ts = [int64](($_.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalMilliseconds); priority = @{1=2;2=3;3=4}[[int]$_.Level]; unit = [string]$_.ProviderName; message = [string]$_.Message } }) | ConvertTo-Json -Depth 3 -Compress`;
async function windowsLogs(windowSeconds) {
  const out = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_LOGS], { SW_WINDOW: String(windowSeconds) });
  if (!out?.trim()) return { logs: [] };
  try { const data = JSON.parse(out); return { logs: (Array.isArray(data) ? data : [data]).map(l => ({ ...l, message: redactLog(l.message ?? '').slice(0, 300) })) }; } catch { return null; }
}

// Тома из /proc/mounts. Агент работает в systemd-песочнице (ProtectSystem=strict, PrivateTmp):
// там весь корень перемонтирован «ro», а /tmp и /var/tmp — bind-маунты того же устройства.
// Поэтому: на одно устройство — один том с самым коротким путём (/ вместо /var/tmp),
// а флаг ro учитываем, только если корень не read-only (то есть песочницы нет).
function linuxDisks(mountsText) {
  const rows = mountsText.split('\n').map(line => { const [dev, mount, fs, opts = ''] = line.split(' '); return { dev, mount: (mount ?? '').replace(/\\040/g, ' '), fs, ro: opts.split(',').includes('ro') }; })
    .filter(r => r.dev && r.mount.startsWith('/') && REAL_FS.has(r.fs) && !r.mount.startsWith('/snap/'));
  const sandboxed = rows.some(r => r.mount === '/' && r.ro);
  const best = new Map();
  for (const r of rows) {
    if (r.ro && !sandboxed) continue; // настоящий read-only том не заполняется — не поднимает «худший диск»
    const cur = best.get(r.dev);
    if (!cur || r.mount.length < cur.length) best.set(r.dev, r.mount);
  }
  return [...best.values()].sort((a, b) => a.length - b.length || a.localeCompare(b)).slice(0, 32);
}

async function linuxExtras() {
  const disks = linuxDisks(readFileSync('/proc/mounts', 'utf8')).map(mount => { try { return { mount, ...diskSample(mount) }; } catch { return null; } }).filter(Boolean);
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
// Успешные входы SSH и sudo за интервал — для детекта аномалий на хабе.
// Из sudo берём только «кто → под кем», без команды: в аргументах бывают пароли.
async function linuxLogins(windowSeconds) {
  const since = `--since=-${Math.max(10, windowSeconds)}s`, out = {};
  const ssh = await run('journalctl', ['--no-pager', '-q', '-o', 'cat', since, '_COMM=sshd', '_COMM=sshd-session']);
  if (ssh !== null) out.logins = ssh.split('\n').map(l => /Accepted (publickey|password|keyboard-interactive)\S* for (\S+) from ([\da-fA-F.:]+) port/.exec(l)).filter(Boolean).map(m => ({ method: m[1].split('/')[0], user: m[2], ip: m[3] })).slice(0, 20);
  const sudo = await run('journalctl', ['--no-pager', '-q', '-o', 'cat', since, '_COMM=sudo']);
  if (sudo !== null) out.sudo = sudo.split('\n').map(l => /^\s*(\S+) : .*;\s*USER=(\S+)\s*;/.exec(l)).filter(Boolean).map(m => ({ user: m[1], as: m[2] })).slice(0, 20);
  return out;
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

// --- HIDS-lite: контроль целостности (FIM) ---
// Как античит, который сверяет хеши файлов клиента: фиксируем отпечатки критичных файлов,
// а сервер сравнивает их с эталоном. Агент только читает, ничего не исправляет.
//  - файл читается → SHA-256 содержимого (h:);
//  - файла не прочитать (0600 root), но stat доступен → отпечаток размера/mtime/ctime/прав/владельца (s:);
//    ctime меняется при любой записи и не выставляется из userspace без смены часов;
//  - каталог закрыт целиком (/root, ~/.ssh 0700) → путь попадает в gaps: «здесь мы слепы».
// Закрыть gaps без root-агента: таймер stackwatch-fim (deploy/agent) с одной capability
// CAP_DAC_READ_SEARCH и без сети пишет манифест в /run/stackwatch-fim, агент его читает.
const FIM_MAX = 300;
const FIM_MANIFEST = process.env.AGENT_FIM_MANIFEST ?? '/run/stackwatch-fim/manifest.json';
const FIM_RULES = [
  ['/etc/ssh', /^sshd_config$/], ['/etc/ssh/sshd_config.d', /\.conf$/],
  ['/etc', /^(sudoers|passwd|group|shadow|gshadow|crontab|ld\.so\.preload|ld\.so\.conf|hosts\.allow|environment)$/],
  ['/etc/sudoers.d', /^[^.~][^~]*$/], ['/etc/cron.d', /^[^.~][^~]*$/], ['/var/spool/cron/crontabs', /^[^.~]/],
  ['/etc/pam.d', /^(sshd|sudo|su|login|common-auth|common-account|common-session|system-auth|password-auth)$/],
  ['/etc/systemd/system', /\.(service|timer|socket|path)$/],
  ['/root/.ssh', /^authorized_keys2?$/]
];
function fimSig(file) {
  const st = statSync(file);
  if (!st.isFile()) return null;
  if (st.size <= 1 << 20) {
    try { return `h:${createHash('sha256').update(readFileSync(file)).digest('hex').slice(0, 32)}`; } catch (e) { if (e.code !== 'EACCES' && e.code !== 'EPERM') throw e; }
  }
  return `s:${createHash('sha256').update(`${st.size}:${st.mtimeMs}:${st.ctimeMs}:${st.mode}:${st.uid}:${st.gid}`).digest('hex').slice(0, 32)}`;
}
function fimScan(rules = FIM_RULES) {
  const entries = new Map(), gaps = [];
  const dirs = [...rules];
  // Домашние каталоги: authorized_keys всех пользователей (ProtectHome=read-only разрешает чтение)
  try { for (const u of readdirSync('/home')) if (/^[\w.-]{1,64}$/.test(u)) dirs.push([`/home/${u}/.ssh`, /^authorized_keys2?$/]); } catch { /* нет /home */ }
  try { for (const d of readdirSync('/etc/systemd/system')) if (/^[\w@.-]+\.service\.d$/.test(d)) dirs.push([`/etc/systemd/system/${d}`, /\.conf$/]); } catch { /* нет systemd */ }
  for (const [dir, re] of dirs) {
    let names;
    try { names = readdirSync(dir); } catch (e) { if (e.code === 'EACCES' || e.code === 'EPERM') gaps.push(dir); continue; }
    for (const name of names.sort()) {
      if (!re.test(name) || entries.size >= FIM_MAX) continue;
      const file = `${dir}/${name}`;
      try { const sig = fimSig(file); if (sig) entries.set(file, sig); } catch (e) { if (e.code === 'EACCES' || e.code === 'EPERM') gaps.push(file); }
    }
  }
  return { entries: [...entries], gaps: gaps.slice(0, 32) };
}
let fimCache = null;
function linuxFim() {
  const now = Date.now();
  // Манифест от привилегированного помощника: свежий (до 2 ч) и не доступный на запись всем
  try {
    const st = statSync(FIM_MANIFEST);
    if (st.isFile() && !(st.mode & 0o022) && now - st.mtimeMs < 7200000) {
      const m = JSON.parse(readFileSync(FIM_MANIFEST, 'utf8'));
      if (Array.isArray(m.entries)) return { entries: m.entries.slice(0, FIM_MAX), gaps: Array.isArray(m.gaps) ? m.gaps.slice(0, 32) : [], source: 'helper' };
    }
  } catch { /* помощника нет — сканируем сами */ }
  if (!fimCache || now - fimCache.at > 300000) fimCache = { at: now, ...fimScan(), source: 'agent' };
  return { entries: fimCache.entries, gaps: fimCache.gaps, source: fimCache.source };
}

// --- Пакеты для проверки по CVE (Debian/Ubuntu) ---
// Отправляем исходные (source) пакеты: по ним индексированы Debian/Ubuntu-адвайзори в OSV.
// Список шлём редко: при изменении или раз в 6 часов. Сверку с базой CVE делает хаб (опционально).
function osEcosystem() {
  try {
    const t = readFileSync('/etc/os-release', 'utf8');
    const id = t.match(/^ID="?([^"\n]+)/m)?.[1], ver = t.match(/^VERSION_ID="?([^"\n]+)/m)?.[1], pretty = t.match(/^VERSION="?([^"\n]+)/m)?.[1] ?? '';
    if (id === 'debian' && /^\d+$/.test(ver ?? '')) return `Debian:${ver}`;
    if (id === 'ubuntu' && /^\d\d\.\d\d$/.test(ver ?? '')) return `Ubuntu:${ver}${/LTS/.test(pretty) ? ':LTS' : ''}`;
  } catch { /* нет os-release */ }
  return null;
}
let pkgCache = null, pkgSent = { digest: null, at: 0 };
async function linuxPackages() {
  const now = Date.now();
  if (!pkgCache || now - pkgCache.at > 3600000) {
    const ecosystem = osEcosystem();
    let list = null, updates = null;
    if (ecosystem) {
      const out = await run('dpkg-query', ['-W', '-f', '${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n']);
      if (out) {
        const set = new Map();
        for (const line of out.split('\n')) { const [st, name, ver] = line.split('\t'); if (st?.startsWith('ii') && name && ver) set.set(`${name}\t${ver}`, [name, ver]); }
        list = [...set.values()].sort((a, b) => a[0].localeCompare(b[0])).slice(0, 5000);
      }
      // Ожидающие security-обновления: симуляция apt без блокировок и записи
      const sim = await run('apt-get', ['-s', '-o', 'Debug::NoLocking=1', 'dist-upgrade']);
      if (sim !== null) updates = sim.split('\n').filter(l => /^Inst /.test(l) && /-security/i.test(l)).length;
    }
    pkgCache = { at: now, ecosystem, list, updates, digest: list ? createHash('sha256').update(JSON.stringify(list)).digest('hex') : null };
  }
  return pkgCache;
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
# 4624 LogonType 10 — успешный вход по RDP (для детекта аномалий): только имя и IP
try { $sec.logins = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -ErrorAction Stop | Where-Object { $_.Properties[8].Value -eq 10 } | Select-Object -First 20 | ForEach-Object { @{ user = [string]$_.Properties[5].Value; ip = [string]$_.Properties[18].Value; method = 'rdp' } }) } catch { }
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
    for (const k of ['listen_ports', 'admins', 'failed_ips', 'logins']) if (data.security && data.security[k] !== undefined && !Array.isArray(data.security[k])) data.security[k] = [data.security[k]];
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
  if (extras.security && process.env.AGENT_LOGINS !== '0') Object.assign(extras.security, await linuxLogins(windowSeconds));
  if (process.platform === 'linux' && process.env.AGENT_TOP !== '0') { try { extras.top = linuxTop(); } catch { /* /proc недоступен */ } }
  if (process.env.AGENT_LOGS === '1') { const l = process.platform === 'linux' ? await linuxLogs(windowSeconds) : process.platform === 'win32' ? await windowsLogs(windowSeconds) : null; if (l) Object.assign(extras, l); }
  if (process.env.AGENT_SECURITY === '0') delete extras.security;
  // Инвентарь («конфиг сервера»): только при изменении или раз в 6 ч. AGENT_INVENTORY=0 — выключить
  if (process.env.AGENT_INVENTORY !== '0') { const inv = await inventory(); if (inv.data && (inv.digest !== invSent.digest || Date.now() - invSent.at > 21600000)) extras.inventory = { ...inv.data, digest: inv.digest }; }
  // AGENT_HIDS=0 отключает контроль целостности и инвентарь пакетов
  if (process.platform === 'linux' && process.env.AGENT_HIDS !== '0') {
    extras.fim = linuxFim();
    const pk = await linuxPackages();
    if (pk.updates !== null) extras.security_updates = pk.updates;
    // Полный список — только если изменился или прошло 6 ч с последней успешной отправки
    if (pk.list && (pk.digest !== pkgSent.digest || Date.now() - pkgSent.at > 21600000)) extras.packages = { ecosystem: pk.ecosystem, digest: pk.digest, list: pk.list };
  }
  // disk = самый заполненный том: алерт должен сработать, даже если забит не системный диск
  if (process.env.AGENT_GATE !== '0') { const g = gateInfo(extras); if (g) extras.gate = g; }
  const disk = extras.disks?.length ? Math.max(...extras.disks.map(d => d.used)) : diskSample().used;
  return { ...base, disk, ...extras };
}

// --- Инвентарь хоста («конфиг сервера») ---
// Паспорт хоста: ОС, CPU, RAM, тома, адреса и снимок важных настроек. Собираем раз в час,
// отправляем при изменении или раз в 6 ч (как список пакетов). Содержимое конфигов не уходит:
// только allowlist ключей с короткими значениями (yes/no/число), разбор — на хосте.
let invCache = null, invSent = { digest: null, at: 0 };
const readText = f => { try { return readFileSync(f, 'utf8'); } catch { return null; } };

// sshd_config: семантика sshd — побеждает ПЕРВОЕ значение ключа, Include подставляется на месте,
// после первого Match глобальные настройки кончаются. Неизвестные ключи (и любые секреты) не читаем.
const SSH_KEYS = {
  permitrootlogin: 'ssh.permit_root_login', passwordauthentication: 'ssh.password_auth',
  kbdinteractiveauthentication: 'ssh.kbd_interactive', challengeresponseauthentication: 'ssh.kbd_interactive',
  permitemptypasswords: 'ssh.permit_empty_passwords', pubkeyauthentication: 'ssh.pubkey_auth',
  x11forwarding: 'ssh.x11_forwarding', maxauthtries: 'ssh.max_auth_tries'
};
// Умолчания OpenSSH 9.x — если ключ нигде не задан, действует именно оно
const SSH_DEFAULTS = { 'ssh.permit_root_login': 'prohibit-password', 'ssh.password_auth': 'yes', 'ssh.kbd_interactive': 'yes', 'ssh.permit_empty_passwords': 'no', 'ssh.pubkey_auth': 'yes', 'ssh.x11_forwarding': 'no', 'ssh.max_auth_tries': 6 };
function sshdSettings(mainFile, readFile = readText, listDir = d => readdirSync(d)) {
  const base = path.dirname(mainFile), found = {}, ports = [];
  let partial = false, stop = false, files = 0;
  // Include: относительные пути — от каталога конфига; глоб только в имени файла (как dir/*.conf)
  const expand = pat => {
    const full = path.isAbsolute(pat) ? pat : path.join(base, pat), dir = path.dirname(full), name = path.basename(full);
    if (!/[*?]/.test(name)) return [full];
    const re = new RegExp(`^${name.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`);
    try { return listDir(dir).filter(f => re.test(f)).sort().map(f => path.join(dir, f)); } catch { partial = true; return []; }
  };
  const visit = (file, depth) => {
    if (stop || depth > 4 || ++files > 64) return;
    const text = readFile(file);
    // Файл есть, но закрыт (cloud-init пишет 50-cloud-init.conf с правами 0600) — значения могут быть неточны
    if (text === null) { partial = true; return; }
    for (const raw of text.split('\n')) {
      const line = raw.replace(/#.*/, '').trim();
      const m = /^([A-Za-z]+)\s*(?:=\s*|\s+)(\S.*)$/.exec(line);
      if (!m) continue;
      const key = m[1].toLowerCase(), val = m[2].trim().replace(/^"(.*)"$/, '$1');
      if (key === 'match') { stop = true; return; }
      if (key === 'include') { for (const pat of val.split(/\s+/)) for (const f of expand(pat)) visit(f, depth + 1); if (stop) return; continue; }
      if (key === 'port') { const p = Number(val); if (Number.isInteger(p) && p > 0 && p < 65536) ports.push(p); continue; }
      const k = SSH_KEYS[key];
      if (k && !(k in found)) found[k] = k === 'ssh.max_auth_tries' ? Number(val) : val.toLowerCase();
    }
  };
  if (readFile(mainFile) === null) return existsSync(mainFile) ? { 'ssh.partial': true } : {};
  visit(mainFile, 0);
  return { ...SSH_DEFAULTS, ...found, 'ssh.ports': ports.length ? [...new Set(ports)] : [22], ...(partial ? { 'ssh.partial': true } : {}) };
}

// Сетевые адреса. Интерфейсы контейнеров/WSL пересоздаются постоянно — в паспорт не берём,
// иначе история изменений превратится в шум. На Windows только IPv4: IPv6 privacy-адреса меняются ежедневно.
const NET_SKIP = /^(lo|veth|br-|docker\d|cali|flannel|cni|lxc|virbr|vnet|tap)|^vEthernet \(WSL|^Loopback/i;
function netInventory() {
  const out = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    if (NET_SKIP.test(name)) continue;
    const addrs = (list ?? []).filter(a => !a.internal && (a.family === 'IPv4' || (process.platform !== 'win32' && !/^fe80:/i.test(a.address)))).map(a => a.cidr ?? a.address);
    if (addrs.length) out.push({ name, addrs: [...new Set(addrs)].slice(0, 8) });
    if (out.length >= 16) break;
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

const SSHD_CONFIG = process.env.AGENT_SSHD_CONFIG || '/etc/ssh/sshd_config';
function helperSshd() {
  try {
    const st = statSync(FIM_MANIFEST);
    if (!st.isFile() || (st.mode & 0o022) || Date.now() - st.mtimeMs > 7200000) return null;
    const m = JSON.parse(readFileSync(FIM_MANIFEST, 'utf8'));
    return m.sshd && typeof m.sshd === 'object' && !Array.isArray(m.sshd) && !m.sshd['ssh.partial'] ? m.sshd : null;
  } catch { return null; }
}
async function linuxInventory() {
  const rel = readText('/etc/os-release') ?? '';
  const osr = k => rel.match(new RegExp(`^${k}="?([^"\\n]+)`, 'm'))?.[1] ?? null;
  const cpuinfo = readText('/proc/cpuinfo') ?? '';
  // Физические ядра: уникальные пары (physical id, core id); в контейнерах/ARM их может не быть
  const cores = new Set(cpuinfo.split('\n\n').map(b => { const p = b.match(/^physical id\s*:\s*(\d+)/m)?.[1], c = b.match(/^core id\s*:\s*(\d+)/m)?.[1]; return p != null && c != null ? `${p}:${c}` : null; }).filter(Boolean));
  const swap = (readText('/proc/meminfo') ?? '').match(/^SwapTotal:\s+(\d+) kB/m);
  // Тома — тем же отбором, что и метрики дисков (linuxDisks учитывает systemd-песочницу), плюс тип ФС
  const mounts = readText('/proc/mounts') ?? '', fsOf = new Map();
  for (const line of mounts.split('\n')) { const [, m, fs] = line.split(' '); if (m && !fsOf.has(m.replace(/\\040/g, ' '))) fsOf.set(m.replace(/\\040/g, ' '), fs); }
  const volumes = linuxDisks(mounts).map(mount => { try { const d = statfsSync(mount); return { mount, fs: fsOf.get(mount) ?? null, size_gb: Math.round(d.blocks * d.bsize / 1e8) / 10 }; } catch { return null; } }).filter(Boolean);
  let settings = sshdSettings(SSHD_CONFIG);
  // Часть конфига закрыта от агента — берём разбор от помощника stackwatch-fim, если он свежий
  if (settings['ssh.partial']) { const h = helperSshd(); if (h) settings = h; }
  settings = { ...settings };
  // Автообновления: только Debian/Ubuntu (unattended-upgrades); для других дистрибутивов ключ не шлём
  if (existsSync('/etc/apt/apt.conf.d')) {
    let on = false;
    try { for (const f of readdirSync('/etc/apt/apt.conf.d')) { const m = (readText(path.join('/etc/apt/apt.conf.d', f)) ?? '').match(/^\s*APT::Periodic::Unattended-Upgrade\s+"(\d+)"/m); if (m) on = m[1] !== '0'; } } catch { /* каталог закрыт */ }
    settings['updates.auto'] = on && existsSync('/usr/bin/unattended-upgrade') ? 'on' : 'off';
  }
  const ntp = await run('timedatectl', ['show', '-p', 'NTPSynchronized', '--value']);
  if (ntp?.trim() === 'yes' || ntp?.trim() === 'no') settings['time.ntp_sync'] = ntp.trim();
  const aslr = readText('/proc/sys/kernel/randomize_va_space');
  if (aslr && /^[0-2]$/.test(aslr.trim())) settings['kernel.aslr'] = Number(aslr.trim());
  const fwd = readText('/proc/sys/net/ipv4/ip_forward');
  if (fwd) settings['net.ip_forward'] = fwd.trim() === '1' ? 'yes' : 'no';
  const se = readText('/sys/fs/selinux/enforce'), aa = readText('/sys/module/apparmor/parameters/enabled');
  if (se !== null) settings['mac.selinux'] = se.trim() === '1' ? 'enforcing' : 'permissive';
  else if (aa !== null) settings['mac.apparmor'] = aa.trim() === 'Y' ? 'on' : 'off';
  const virt = await run('systemd-detect-virt', []);
  return {
    os: { name: osr('NAME'), version: osr('VERSION_ID'), build: null, kernel: os.release(), arch: os.arch(), virt: virt?.trim().slice(0, 32) || null, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone },
    cpu: { model: os.cpus()[0]?.model?.trim() ?? null, cores: cores.size || null, threads: os.cpus().length || null },
    memory: { total_mb: Math.round(os.totalmem() / 1048576), swap_mb: swap ? Math.round(Number(swap[1]) / 1024) : null },
    volumes, net: netInventory(), settings
  };
}

// Windows: статический скрипт, только чтение реестра/CIM. BitLocker — через свойство оболочки:
// Get-BitLockerVolume требует администратора, а агент работает как LOCAL SERVICE.
const PS_INVENTORY = `
$ErrorActionPreference = 'SilentlyContinue'
$r = @{}; $s = @{}
$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
$r.os = @{ name = (Get-CimInstance Win32_OperatingSystem).Caption; version = [string]$cv.DisplayVersion; build = "$($cv.CurrentBuild).$($cv.UBR)" }
$cpu = @(Get-CimInstance Win32_Processor)
$r.cores = [int]($cpu | Measure-Object NumberOfCores -Sum).Sum
$r.swap_mb = [int](@(Get-CimInstance Win32_PageFileUsage) | Measure-Object AllocatedBaseSize -Sum).Sum
$r.volumes = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 0 } | ForEach-Object { @{ mount = $_.DeviceID; fs = [string]$_.FileSystem; size_gb = [math]::Round($_.Size / 1GB, 1) } })
$ts = Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server'
if ($ts) { $s['rdp.enabled'] = $(if ($ts.fDenyTSConnections -eq 0) { 'yes' } else { 'no' }) }
$nla = Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'
if ($nla) { $s['rdp.nla'] = $(if ($nla.UserAuthentication -eq 1) { 'yes' } else { 'no' }) }
$smb = Get-SmbServerConfiguration
if ($smb) { $s['smb.v1'] = $(if ($smb.EnableSMB1Protocol) { 'on' } else { 'off' }) }
$uac = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
if ($uac) { $s['uac.enabled'] = $(if ($uac.EnableLUA -eq 0) { 'no' } else { 'yes' }) }
$au = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'
$s['updates.auto'] = $(if ($au -and $au.NoAutoUpdate -eq 1) { 'off' } else { 'on' })
try { $bl = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\\').Self.ExtendedProperty('System.Volume.BitLockerProtection'); $s['bitlocker.system'] = $(if ($bl -eq 1) { 'on' } elseif ($bl -eq 2) { 'off' } else { 'unknown' }) } catch { }
$r.settings = $s
$r | ConvertTo-Json -Depth 4 -Compress
`;
async function windowsInventory() {
  const out = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_INVENTORY]);
  let d = {};
  try { d = JSON.parse(out?.trim() || '{}'); } catch { /* вывод не JSON */ }
  if (d.volumes && !Array.isArray(d.volumes)) d.volumes = [d.volumes];
  const sshd = sshdSettings(path.join(process.env.ProgramData ?? 'C:\\ProgramData', 'ssh', 'sshd_config'));
  return {
    os: { name: d.os?.name ?? null, version: d.os?.version || null, build: d.os?.build ?? null, kernel: os.release(), arch: os.arch(), virt: null, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone },
    cpu: { model: os.cpus()[0]?.model?.trim() ?? null, cores: d.cores || null, threads: os.cpus().length || null },
    memory: { total_mb: Math.round(os.totalmem() / 1048576), swap_mb: Number.isInteger(d.swap_mb) ? d.swap_mb : null },
    volumes: d.volumes ?? [], net: netInventory(), settings: { ...sshd, ...(d.settings ?? {}) }
  };
}

async function inventory() {
  const now = Date.now();
  if (!invCache || now - invCache.at > 3600000) {
    const data = process.platform === 'linux' ? await linuxInventory() : process.platform === 'win32' ? await windowsInventory() : null;
    invCache = { at: now, data, digest: data ? createHash('sha256').update(JSON.stringify(data)).digest('hex') : null };
  }
  return invCache;
}

// ================= push =================
function pushKey() {
  const file = process.env.PUSH_KEY_FILE || (process.env.CREDENTIALS_DIRECTORY ? path.join(process.env.CREDENTIALS_DIRECTORY, 'push_key') : '');
  const key = (file ? readFileSync(file, 'utf8') : process.env.PUSH_KEY ?? '').trim();
  if (!/^[a-f\d]{64}$/.test(key)) { console.error('Ключ push-агента должен быть 64 hex-символа (выдаётся панелью при создании проверки).'); process.exit(1); }
  return key;
}

// mTLS (необязательно): AGENT_TLS_CERT/AGENT_TLS_KEY — сертификат хоста от CA хаба (CN = MONITOR_ID),
// AGENT_TLS_CA — CA сервера, если сертификат хаба не публичный. fetch не умеет клиентские
// сертификаты, поэтому в этом режиме используем https.request.
function tlsOptions() {
  const { AGENT_TLS_CERT: cert, AGENT_TLS_KEY: key, AGENT_TLS_CA: ca } = process.env;
  if (!cert && !key) return null;
  if (!cert || !key) { console.error('Для mTLS задайте и AGENT_TLS_CERT, и AGENT_TLS_KEY.'); process.exit(1); }
  return { cert: readFileSync(cert), key: readFileSync(key), ...(ca ? { ca: readFileSync(ca) } : {}), minVersion: 'TLSv1.3' };
}
function postMtls(target, body, headers, tls) {
  return new Promise((resolve, reject) => {
    const req = https.request(target, { method: 'POST', headers: { ...headers, 'Content-Length': Buffer.byteLength(body) }, timeout: 10000, ...tls }, res => {
      const chunks = []; let size = 0;
      res.on('data', c => { size += c.length; if (size <= 65536) chunks.push(c); });
      res.on('end', () => { const text = Buffer.concat(chunks).toString('utf8'); resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, json: async () => JSON.parse(text), text: async () => text }); });
    });
    req.on('timeout', () => req.destroy(Error('timeout')));
    req.on('error', reject);
    req.end(body);
  });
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
  const tls = tlsOptions();
  if (tls && base.protocol !== 'https:') { console.error('mTLS требует https:// в STACKWATCH_URL (порт MTLS_PORT хаба).'); process.exit(1); }
  let interval = Math.max(10, Math.min(3600, Number(process.env.PUSH_INTERVAL) || 30));
  const target = new URL(`/api/ingest/${id}`, base.origin);
  let lastTs = 0, timer, stopping = false, failures = 0;

  async function tick() {
    try {
      const data = await collect(interval);
      // Объявляем имена runbooks (не юниты) и отдаём итоги выполненных команд
      const results = runbookResults.slice(); // удаляем из очереди только после успешной отправки
      const body = JSON.stringify({ ...data, ...(runbookAllow.size ? { runbooks: [...runbookAllow.keys()] } : {}), ...(results.length ? { runbook_results: results } : {}) });
      // Строго растущий timestamp: сервер отбрасывает повторы и пакеты «из прошлого»
      const ts = String(Math.max(Date.now(), lastTs + 1)); lastTs = Number(ts);
      const hash = createHash('sha256').update(body).digest('hex');
      const signature = createHmac('sha256', key).update(`v1:${id}:${ts}:${hash}`).digest('hex');
      const headers = { 'Content-Type': 'application/json', 'User-Agent': `StackWatch-Agent/${VERSION}`, 'X-StackWatch-Timestamp': ts, 'X-StackWatch-Signature': signature };
      const res = tls ? await postMtls(target, body, headers, tls) : await fetch(target, { method: 'POST', body, redirect: 'error', signal: AbortSignal.timeout(10000), headers });
      if (res.ok) {
        const reply = await res.json().catch(() => ({}));
        // Интервал задаёт сервер (в пределах), чтобы менять его из панели без захода на хост
        if (Number.isInteger(reply.interval_seconds)) interval = Math.max(10, Math.min(3600, reply.interval_seconds));
        if (data.packages) pkgSent = { digest: data.packages.digest, at: Date.now() };
        if (data.inventory) invSent = { digest: data.inventory.digest, at: Date.now() };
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
  console.log(`StackWatch agent ${VERSION} (push${tls ? ', mTLS' : ''}) → ${target.origin}, каждые ${interval} с`);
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

// ================= самообновление (помощник stackwatch-agent-update) =================
// Сам агент работает в песочнице (DynamicUser, ProtectSystem=strict) и свой файл менять не может —
// и не должен. Обновляет отдельный короткоживущий помощник по таймеру (Linux: systemd oneshot от root
// с записью только в каталог агента и конфиг; Windows: задача от SYSTEM). Как патчер лаунчера:
//   1) берёт у хаба /agent.mjs.minisig и сравнивает версию с установленной (дёшево, без скачивания кода);
//   2) скачивает /agent.mjs, проверяет подпись ЗАКРЕПЛЁННЫМ ключом (release.pub, не с хаба) и запрет отката;
//   3) node --check, атомарная замена (tmp + rename), предыдущая версия остаётся agent.prev.mjs;
//   4) перезапуск агента и проверка, что он жив; нет — возврат прежнего файла и пометка версии как плохой.
// Выключатель: AGENT_AUTO_UPDATE=0 в agent.env (Linux) / update-agent.cmd (Windows).
const UPDATE_SIG_MAX = 4096, UPDATE_CODE_MAX = 4 * 1024 * 1024;
const semverNewer = (a, b) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
const SEMVER = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;

function verifyAgentRelease(pubText, code, sigText, minVersion) {
  const line = String(pubText).split(/\r?\n/).map(l => l.trim()).find(l => l && !l.startsWith('untrusted comment:'));
  const pb = Buffer.from(line ?? '', 'base64');
  if (pb.length !== 42 || pb.subarray(0, 2).toString() !== 'Ed') throw Error('Некорректный закреплённый ключ.');
  const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pb.subarray(10)]), format: 'der', type: 'spki' });
  const L = String(sigText).split(/\r?\n/);
  if (L.length < 4 || !L[2].startsWith('trusted comment: ')) throw Error('Некорректная подпись.');
  const sb = Buffer.from(L[1], 'base64');
  if (sb.length !== 74 || sb.subarray(0, 2).toString() !== 'ED') throw Error('Некорректная подпись.');
  if (!sb.subarray(2, 10).equals(pb.subarray(2, 10))) throw Error('Подпись сделана другим ключом.');
  const sig = sb.subarray(10);
  if (!verifySig(null, createHash('blake2b512').update(code).digest(), key, sig)) throw Error('Подпись agent.mjs неверна.');
  const t = L[2].slice('trusted comment: '.length);
  if (!verifySig(null, Buffer.concat([sig, Buffer.from(t)]), key, Buffer.from(L[3], 'base64'))) throw Error('Подпись комментария неверна.');
  const f = Object.fromEntries(t.split(/\s+/).map(p => p.split('=')).filter(p => p.length === 2));
  if (f.file !== 'agent.mjs' || !SEMVER.test(f.version ?? '')) throw Error('Подпись не для agent.mjs.');
  if (!semverNewer(f.version, minVersion)) throw Error(`Версия ${f.version} не новее установленной ${minVersion} — откат запрещён.`);
  if (!code.toString().includes(`const VERSION = '${f.version}'`)) throw Error('Версия в подписи не совпадает с кодом.');
  return f.version;
}

async function fetchLimited(url, max) {
  const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(30000), headers: { 'User-Agent': `StackWatch-Agent/${VERSION} updater` } });
  if (!res.ok) throw Error(`${url.pathname}: HTTP ${res.status}`);
  if (Number(res.headers.get('content-length') ?? 0) > max) throw Error(`${url.pathname}: слишком большой ответ.`);
  const chunks = []; let size = 0;
  for await (const c of res.body) { size += c.length; if (size > max) throw Error(`${url.pathname}: слишком большой ответ.`); chunks.push(c); }
  return Buffer.concat(chunks);
}

const writeDurable = (file, data, mode) => { const fd = openSync(file, 'w', mode); try { writeFileSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); } };

// Перезапуск и проверка «жив ли агент» — через менеджер служб ОС; команды фиксированы, без shell
const serviceOps = process.platform === 'win32' ? {
  restart: async () => { await run('schtasks.exe', ['/End', '/TN', 'StackWatch Agent']); return (await run('schtasks.exe', ['/Run', '/TN', 'StackWatch Agent'])) !== null; },
  alive: async () => /"Running"/.test(await run('schtasks.exe', ['/Query', '/TN', 'StackWatch Agent', '/FO', 'CSV', '/NH']) ?? '')
} : {
  restart: async () => (await run('systemctl', ['try-restart', 'stackwatch-agent.service'])) !== null,
  // active и ни одного автоматического рестарта (упавший агент systemd перезапускает каждые 10 с)
  alive: async () => /ActiveState=active/.test(await run('systemctl', ['show', '-p', 'ActiveState', 'stackwatch-agent.service']) ?? '') && /NRestarts=0\b/.test(await run('systemctl', ['show', '-p', 'NRestarts', 'stackwatch-agent.service']) ?? '')
};

async function selfUpdate({ ops = serviceOps, settleMs = 1000 * Math.max(1, Math.min(120, Number(process.env.AGENT_UPDATE_SETTLE_SECONDS) || 20)) } = {}) {
  const log = m => console.log(`[update] ${m}`);
  if (process.env.AGENT_AUTO_UPDATE === '0') return log('AGENT_AUTO_UPDATE=0 — автообновление выключено.'), 0;
  const self = path.resolve(process.argv[1]), dir = path.dirname(self);
  const conf = process.env.AGENT_CONF_DIR || (process.platform === 'win32' ? dir : '/etc/stackwatch-agent');
  const pinFile = path.join(conf, 'release.pub'), verFile = path.join(conf, 'release.version'), badFile = path.join(conf, 'update.bad');
  if (!existsSync(pinFile)) return log(`Нет закреплённого ключа ${pinFile} — ставлю только подписанные версии; переустановите агент с подписью.`), 0;
  const base = new URL(process.env.AGENT_UPDATE_URL || process.env.STACKWATCH_URL || '');
  const loopback = ['127.0.0.1', '[::1]', 'localhost'].includes(base.hostname);
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) throw Error('Адрес хаба должен быть https://');
  const read = f => { try { return readFileSync(f, 'utf8').trim(); } catch { return ''; } };
  const pinned = SEMVER.test(read(verFile)) ? read(verFile) : '0.0.0';
  const installed = semverNewer(pinned, VERSION) ? pinned : VERSION;

  const sig = await fetchLimited(new URL('/agent.mjs.minisig', base.origin), UPDATE_SIG_MAX);
  // Предварительный взгляд на версию (без доверия): не качаем код, если обновлять нечего
  const offered = /^trusted comment: .*\bversion=(\d+\.\d+\.\d+)/m.exec(sig.toString())?.[1] ?? '';
  if (!SEMVER.test(offered) || !semverNewer(offered, installed)) return log(`Установлена актуальная версия ${installed}.`), 0;
  if (read(badFile) === offered) return log(`${offered} уже откатывалась после неудачного запуска — жду следующей версии.`), 0;
  const code = await fetchLimited(new URL('/agent.mjs', base.origin), UPDATE_CODE_MAX);
  const version = verifyAgentRelease(readFileSync(pinFile, 'utf8'), code, sig.toString(), installed);
  log(`Подпись ${version} верна, устанавливаю (было ${installed}).`);

  const next = path.join(dir, 'agent.new.mjs'), prev = path.join(dir, 'agent.prev.mjs');
  writeDurable(next, code, 0o644);
  if (await run(process.execPath, ['--check', next]) === null) { rmSync(next, { force: true }); throw Error('Новый agent.mjs не прошёл node --check.'); }
  copyFileSync(self, prev);
  renameSync(next, self); // атомарно: агент при перезапуске видит либо старый, либо новый файл целиком
  writeDurable(verFile, version, 0o600);

  const rollback = async reason => {
    renameSync(prev, self); writeDurable(verFile, pinned === '0.0.0' ? VERSION : pinned, 0o600); writeDurable(badFile, version, 0o600);
    await ops.restart();
    throw Error(`${reason} — вернул ${installed}, версия ${version} помечена как неудачная.`);
  };
  if (!await ops.restart()) await rollback('Не удалось перезапустить агента');
  await new Promise(r => setTimeout(r, settleMs));
  if (!await ops.alive()) await rollback('Новый агент не держится запущенным');
  rmSync(badFile, { force: true });
  log(`Готово: агент обновлён ${installed} -> ${version}.`);
  return 0;
}

if (process.argv.includes('--fim-manifest')) {
  // Режим помощника (таймер stackwatch-fim): только скан и запись манифеста, без сети.
  // Запись атомарная (tmp + rename), права 0644: внутри только пути и хеши, без содержимого.
  const out = process.argv[process.argv.indexOf('--fim-manifest') + 1] ?? FIM_MANIFEST;
  const tmp = `${out}.tmp`;
  // sshd: помощник с CAP_DAC_READ_SEARCH видит закрытые Include (0600) и кладёт в манифест
  // только разобранные allowlist-ключи (yes/no/число), не содержимое файлов
  writeFileSync(tmp, JSON.stringify({ version: VERSION, at: Date.now(), ...fimScan(), sshd: sshdSettings(SSHD_CONFIG) }), { mode: 0o644 });
  renameSync(tmp, out);
  process.exit(0);
} else if (process.argv.includes('--self-update')) {
  selfUpdate().then(code => process.exit(code), e => { console.error(`[update] ОШИБКА: ${e.message}`); process.exit(1); });
} else if (process.argv.includes('--collect-once')) {
  // Диагностика на хосте: что именно агент отправит (ключ не нужен)
  cpuSample(); setTimeout(async () => { console.log(JSON.stringify(await collect(), null, 2)); process.exit(0); }, 1000);
} else if (process.env.STACKWATCH_URL) startPush();
else startPull();
