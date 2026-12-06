// Инвентарь хоста («конфиг сервера»): железо, ОС, тома, сеть и снимок важных настроек безопасности.
//
// Модель — как «паспорт» игрового билда: агент редко (при изменении или раз в 6 ч) присылает
// сводку, хаб хранит последнюю версию и историю отличий. Содержимое конфигов НЕ передаётся:
// только allowlist ключей с перечислимыми значениями (yes/no, число, on/off). Секретов тут нет
// по построению — агент физически не шлёт ничего, кроме этих полей.
//
// Агент — недоверенный источник: всё ниже проходит через whitelist, длины и диапазоны ограничены.
import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';

const MAX_CHANGES = 30;
// Как в lib/ingest.mjs: без управляющих, bidi-override и невидимых символов (trojan source)
const str = (v, max) => typeof v === 'string' ? (v.replace(/[\u0000-\u001f\u007f​‎‏‪-‮⁦-⁩]/g, '').trim().slice(0, max) || null) : null;
const int = (v, min, max) => Number.isInteger(v) && v >= min && v <= max ? v : null;
const num = (v, max) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max ? Math.round(v * 100) / 100 : null;
const oneOf = list => v => list.includes(v) ? v : null;
const YN = oneOf(['yes', 'no']);
const ONOFF = oneOf(['on', 'off']);

// Allowlist настроек: ключ → валидатор значения. Всё, чего здесь нет, отбрасывается.
export const SETTINGS = {
  // OpenSSH (эффективные значения с учётом умолчаний; partial — часть Include не прочитана)
  'ssh.permit_root_login': oneOf(['yes', 'no', 'prohibit-password', 'without-password', 'forced-commands-only']),
  'ssh.password_auth': YN,
  'ssh.kbd_interactive': YN,
  'ssh.permit_empty_passwords': YN,
  'ssh.pubkey_auth': YN,
  'ssh.x11_forwarding': YN,
  'ssh.max_auth_tries': v => int(v, 0, 1000),
  'ssh.ports': v => Array.isArray(v) ? [...new Set(v.filter(p => Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => a - b).slice(0, 8) : null,
  'ssh.partial': v => typeof v === 'boolean' ? v : null,
  // Обновления и время
  'updates.auto': ONOFF,
  'time.ntp_sync': YN,
  // Ядро Linux
  'kernel.aslr': v => int(v, 0, 2),
  'net.ip_forward': YN,
  'mac.apparmor': ONOFF,
  'mac.selinux': oneOf(['enforcing', 'permissive', 'disabled']),
  // Windows
  'rdp.enabled': YN,
  'rdp.nla': YN,
  'smb.v1': ONOFF,
  'uac.enabled': YN,
  'bitlocker.system': oneOf(['on', 'off', 'unknown'])
};

export function sanitizeInventory(inv) {
  if (!inv || typeof inv !== 'object' || Array.isArray(inv)) return null;
  const o = inv.os && typeof inv.os === 'object' ? inv.os : {};
  const c = inv.cpu && typeof inv.cpu === 'object' ? inv.cpu : {};
  const m = inv.memory && typeof inv.memory === 'object' ? inv.memory : {};
  const out = {
    os: { name: str(o.name, 128), version: str(o.version, 64), build: str(o.build, 64), kernel: str(o.kernel, 128), arch: str(o.arch, 16), virt: str(o.virt, 32), timezone: str(o.timezone, 64) },
    cpu: { model: str(c.model, 128), cores: int(c.cores, 1, 4096), threads: int(c.threads, 1, 8192) },
    memory: { total_mb: int(m.total_mb, 1, 1 << 30), swap_mb: int(m.swap_mb, 0, 1 << 30) },
    volumes: (Array.isArray(inv.volumes) ? inv.volumes : []).slice(0, 32)
      .map(v => ({ mount: str(v?.mount, 128), fs: str(v?.fs, 16), size_gb: num(v?.size_gb, 1e6) })).filter(v => v.mount),
    net: (Array.isArray(inv.net) ? inv.net : []).slice(0, 16).map(n => ({
      name: str(n?.name, 64),
      // Адрес/префикс: адрес проверяем net.isIP, префикс — числом в пределах семейства
      addrs: (Array.isArray(n?.addrs) ? n.addrs : []).slice(0, 8).map(a => {
        if (typeof a !== 'string' || a.length > 50) return null;
        const [ip, pfx] = a.split('/'), fam = isIP(ip);
        return fam && (pfx === undefined || int(Number(pfx), 0, fam === 4 ? 32 : 128) !== null && /^\d{1,3}$/.test(pfx)) ? a : null;
      }).filter(Boolean)
    })).filter(n => n.name),
    settings: {}
  };
  if (inv.settings && typeof inv.settings === 'object' && !Array.isArray(inv.settings)) {
    for (const [k, check] of Object.entries(SETTINGS)) {
      if (!Object.hasOwn(inv.settings, k)) continue;
      const v = check(inv.settings[k]);
      if (v !== null) out.settings[k] = v;
    }
  }
  const any = Object.values(out.os).some(v => v !== null) || out.cpu.model || out.memory.total_mb || out.volumes.length || out.net.length || Object.keys(out.settings).length;
  return any ? out : null;
}

// Риски в настройках. crit — прямой путь к компрометации, warn — ослабление защиты.
export function inventoryRisks(inv) {
  const s = inv?.settings ?? {}, r = [];
  const add = (level, key, text) => r.push({ level, key, text });
  if (s['ssh.permit_root_login'] === 'yes') add(s['ssh.password_auth'] === 'yes' ? 'crit' : 'warn', 'ssh.permit_root_login', s['ssh.password_auth'] === 'yes' ? 'SSH: вход root по паролю разрешён' : 'SSH: вход root разрешён (PermitRootLogin yes)');
  if (s['ssh.permit_empty_passwords'] === 'yes') add('crit', 'ssh.permit_empty_passwords', 'SSH: разрешены пустые пароли');
  if (s['ssh.password_auth'] === 'yes') add('warn', 'ssh.password_auth', 'SSH: вход по паролю включён — перебор возможен, лучше только ключи');
  if (s['ssh.kbd_interactive'] === 'yes' && s['ssh.password_auth'] !== 'yes') add('warn', 'ssh.kbd_interactive', 'SSH: KbdInteractiveAuthentication включён — через PAM это тот же вход по паролю');
  if (s['ssh.x11_forwarding'] === 'yes') add('warn', 'ssh.x11_forwarding', 'SSH: X11Forwarding включён');
  if (Number.isInteger(s['ssh.max_auth_tries']) && s['ssh.max_auth_tries'] > 6) add('warn', 'ssh.max_auth_tries', `SSH: MaxAuthTries ${s['ssh.max_auth_tries']} (больше 6)`);
  if (s['ssh.partial']) add('warn', 'ssh.partial', 'SSH: часть конфига закрыта от агента (0600) — значения выше могут быть неточны; поставьте помощник stackwatch-fim');
  if (s['updates.auto'] === 'off') add('warn', 'updates.auto', 'Автоматические обновления безопасности выключены');
  // Агент подписывает пакеты с окном ±60 с: без NTP хост рано или поздно выпадет по «времени вне окна»
  if (s['time.ntp_sync'] === 'no') add('warn', 'time.ntp_sync', 'Часы не синхронизированы (NTP) — подписи агента и TLS могут отказать');
  if (Number.isInteger(s['kernel.aslr']) && s['kernel.aslr'] < 2) add('warn', 'kernel.aslr', `ASLR ослаблен (randomize_va_space=${s['kernel.aslr']})`);
  if (s['mac.apparmor'] === 'off' && !s['mac.selinux']) add('warn', 'mac.apparmor', 'AppArmor выключен');
  if (s['mac.selinux'] === 'disabled') add('warn', 'mac.selinux', 'SELinux выключен');
  if (s['rdp.enabled'] === 'yes' && s['rdp.nla'] === 'no') add('crit', 'rdp.nla', 'RDP без NLA — экран входа доступен до аутентификации');
  if (s['smb.v1'] === 'on') add('crit', 'smb.v1', 'SMBv1 включён (класс EternalBlue)');
  if (s['uac.enabled'] === 'no') add('crit', 'uac.enabled', 'UAC выключен');
  if (s['bitlocker.system'] === 'off') add('warn', 'bitlocker.system', 'BitLocker на системном диске выключен');
  return r;
}

const SETTING_LABEL = {
  'ssh.permit_root_login': 'SSH PermitRootLogin', 'ssh.password_auth': 'SSH PasswordAuthentication', 'ssh.kbd_interactive': 'SSH KbdInteractiveAuthentication',
  'ssh.permit_empty_passwords': 'SSH PermitEmptyPasswords', 'ssh.pubkey_auth': 'SSH PubkeyAuthentication', 'ssh.x11_forwarding': 'SSH X11Forwarding',
  'ssh.max_auth_tries': 'SSH MaxAuthTries', 'ssh.ports': 'SSH порт', 'ssh.partial': 'SSH конфиг прочитан частично',
  'updates.auto': 'Автообновления', 'time.ntp_sync': 'NTP', 'kernel.aslr': 'ASLR', 'net.ip_forward': 'IP forwarding',
  'mac.apparmor': 'AppArmor', 'mac.selinux': 'SELinux', 'rdp.enabled': 'RDP', 'rdp.nla': 'RDP NLA', 'smb.v1': 'SMBv1', 'uac.enabled': 'UAC', 'bitlocker.system': 'BitLocker (системный)'
};
export const settingLabel = k => SETTING_LABEL[k] ?? k;
const show = v => v === undefined || v === null ? '—' : Array.isArray(v) ? v.join(', ') || '—' : String(v);

// Человекочитаемые отличия двух снимков. Мелочи (uptime, свободное место) сюда не входят:
// это «что поменяли на сервере», а не метрики.
export function inventoryDiff(prev, next) {
  if (!prev || !next) return [];
  const out = [];
  const field = (label, a, b) => { if (show(a) !== show(b)) out.push(`${label}: ${show(a)} → ${show(b)}`); };
  field('ОС', [prev.os?.name, prev.os?.version].filter(Boolean).join(' '), [next.os?.name, next.os?.version].filter(Boolean).join(' '));
  field('Сборка', prev.os?.build, next.os?.build);
  field('Ядро', prev.os?.kernel, next.os?.kernel);
  field('CPU', prev.cpu?.model, next.cpu?.model);
  field('Ядер/потоков', `${show(prev.cpu?.cores)}/${show(prev.cpu?.threads)}`, `${show(next.cpu?.cores)}/${show(next.cpu?.threads)}`);
  // RAM и swap: сравниваем с точностью до 1% — ядро может «съесть» пару мегабайт после обновления
  const near = (a, b) => Number.isInteger(a) && Number.isInteger(b) && Math.abs(a - b) <= Math.max(a, b) * 0.01;
  if (!near(prev.memory?.total_mb, next.memory?.total_mb)) field('RAM, МБ', prev.memory?.total_mb, next.memory?.total_mb);
  if (!near(prev.memory?.swap_mb, next.memory?.swap_mb) && (prev.memory?.swap_mb || next.memory?.swap_mb)) field('Swap, МБ', prev.memory?.swap_mb, next.memory?.swap_mb);
  field('Часовой пояс', prev.os?.timezone, next.os?.timezone);
  const vol = list => new Map((list ?? []).map(v => [v.mount, v]));
  const pv = vol(prev.volumes), nv = vol(next.volumes);
  for (const [k, v] of nv) {
    const p = pv.get(k);
    if (!p) out.push(`Том добавлен: ${k} (${show(v.fs)}, ${show(v.size_gb)} ГБ)`);
    else if (typeof p.size_gb === 'number' && typeof v.size_gb === 'number' && Math.abs(p.size_gb - v.size_gb) > Math.max(1, p.size_gb * 0.02)) out.push(`Том ${k}: ${p.size_gb} → ${v.size_gb} ГБ`);
  }
  for (const k of pv.keys()) if (!nv.has(k)) out.push(`Том удалён: ${k}`);
  const addrs = list => new Set((list ?? []).flatMap(n => n.addrs.map(a => `${n.name} ${a}`)));
  const pa = addrs(prev.net), na = addrs(next.net);
  for (const a of na) if (!pa.has(a)) out.push(`Новый адрес: ${a}`);
  for (const a of pa) if (!na.has(a)) out.push(`Адрес пропал: ${a}`);
  for (const k of new Set([...Object.keys(prev.settings ?? {}), ...Object.keys(next.settings ?? {})])) field(settingLabel(k), prev.settings?.[k], next.settings?.[k]);
  return out.slice(0, 50);
}

// Хранилище: последняя версия + история отличий в settings (как инвентарь пакетов для CVE).
// В историю проверок (каждые 30 с) инвентарь не попадает — он большой и меняется редко.
export class Inventory {
  constructor(store) { this.store = store; }
  key(id) { return `inventory:${id}`; }
  get(id) { return this.store.setting(this.key(id)); }
  // Возвращает { changes, newRisks } — новые риски (которых не было в прошлом снимке) для оповещения
  accept(m, inv, now = Date.now()) {
    // Раз в час подчищаем инвентарь удалённых хостов
    if (!this.prunedAt || now - this.prunedAt > 3600000) { this.prunedAt = now; this.prune(); }
    const prev = this.get(m.id);
    const changes = prev ? inventoryDiff(prev.data, inv) : [];
    const before = new Set(prev ? inventoryRisks(prev.data).map(r => `${r.key}:${r.level}`) : []);
    // Первый снимок — эталон: тревожить по нему нечем, риски видны в окне хоста
    const newRisks = prev ? inventoryRisks(inv).filter(r => !before.has(`${r.key}:${r.level}`)) : [];
    const history = prev?.history ?? [];
    if (changes.length) history.unshift({ id: randomUUID(), at: now, items: changes });
    this.store.setSetting(this.key(m.id), { data: inv, received_at: now, changed_at: changes.length ? now : prev?.changed_at ?? now, first_at: prev?.first_at ?? now, history: history.slice(0, MAX_CHANGES) });
    return { changes, newRisks };
  }
  report(id) {
    const v = this.get(id);
    if (!v) return { data: null, settings: [], risks: [], history: [] };
    // Подписи настроек отдаёт сервер: в UI нет второй копии словаря
    const settings = Object.entries(v.data?.settings ?? {}).map(([key, value]) => ({ key, label: settingLabel(key), value: show(value) }));
    return { data: v.data, settings, risks: inventoryRisks(v.data), received_at: v.received_at, changed_at: v.changed_at, first_at: v.first_at, history: v.history ?? [] };
  }
  // Хост удалён — его инвентарь тоже (без правки обработчика удаления, как в CveScanner)
  prune() {
    const alive = new Set(this.store.all().map(m => m.id));
    for (const { key } of this.store.db?.prepare("SELECT key FROM settings WHERE key LIKE 'inventory:%'").all() ?? []) if (!alive.has(key.slice(10))) this.store.db.prepare('DELETE FROM settings WHERE key=?').run(key);
  }
}
