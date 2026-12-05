// Корреляция инцидентов: один инцидент вместо каскада.
//
// Интуиция: как в игре, когда падает мастер-сервер лобби, не нужно 30 алертов «упал матч №N» —
// нужен один «упало лобби» и список затронутых. Первый сбой (корень) алертит сразу,
// следующие связанные — без отдельных сообщений, одной сводкой к корню.
//
// Правила связи (по приоритету):
//   1. dependency — у сервера задано depends_on, и у того открыт инцидент (окно не важно);
//   2. host       — общий хост (адрес из target, hostname от push-агента) в пределах окна;
//   3. storm      — массовый сбой: уже есть stormMin-1 недавних корневых падений (только down).

// Ключи хоста. Данные агента недоверенные: берём только короткую строку и нормализуем.
export function hostKeys(m, state) {
  const keys = new Set();
  const add = v => { const k = String(v ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, ''); if (k && k.length <= 253 && /^[a-z\d.:_-]+$/.test(k) && !['localhost', '127.0.0.1', '::1'].includes(k)) keys.add(k); };
  if (m.kind === 'tcp' || m.kind === 'game') add(m.target);
  else if (m.kind === 'http' || m.kind === 'agent') { try { add(new URL(m.target).hostname); } catch { /* некорректный адрес — без ключа */ } }
  else if (m.kind === 'push') {
    add(m.target); // описание хоста, если пользователь вписал туда IP/домен
    try { add(JSON.parse(state?.result ?? 'null')?.metrics?.hostname); } catch { /* нет данных */ }
  }
  return keys;
}

export const reasonText = { dependency: 'зависимость', host: 'общий хост', storm: 'массовый сбой' };
