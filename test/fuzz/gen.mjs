// Генератор входов для фаззинга: детерминированный PRNG (воспроизводимость по seed) +
// структурные мутации валидных образцов. Как «chaos monkey» для сетевого кода игры:
// случайные пакеты, но так, чтобы глубоко проходить через парсер, а не отваливаться на первом if.
export function rng(seed) {
  // mulberry32: быстрый и детерминированный; криптостойкость здесь не нужна
  let a = seed >>> 0;
  const next = () => { a |= 0; a = a + 0x6d2b79f5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
  const int = (lo, hi) => lo + Math.floor(next() * (hi - lo + 1));
  const pick = list => list[int(0, list.length - 1)];
  return { next, int, pick, bool: () => next() < 0.5 };
}

// Заголовки HTTP в Node — всегда строки: для них берём только строковые значения
export const header = r => { const v = value(r); return typeof v === 'string' ? v : JSON.stringify(v) ?? ''; };

// Неприятные строки: управляющие символы, bidi-override, суррогаты, SQL/HTML/FTS-синтаксис, длинные
const NASTY = ['', ' ', '\0', '‮', '⁦evil⁩', '\ud800', '￿', '<script>alert(1)</script>', "'; DROP TABLE checks;--", '"', 'NEAR(a b)', '*', '../../etc/passwd', '%00', '\r\n\r\n', '__proto__', 'constructor', '0x41', 'SHA256:' + 'A'.repeat(43), 'a'.repeat(5000), '🙂'.repeat(300)];
const NUMS = [0, -0, -1, 1, 0.5, 99.99, 100, 100.0001, 1e308, -1e308, Number.MAX_SAFE_INTEGER, 2 ** 53 + 1, NaN, Infinity, -Infinity, 65535, 65536, 1e6, 1e7];

export function value(r, depth = 0) {
  const k = r.int(0, depth > 3 ? 4 : 7);
  switch (k) {
    case 0: return r.pick(NUMS);
    case 1: return r.pick(NASTY);
    case 2: return r.bool();
    case 3: return null;
    case 4: return r.int(-1000, 100000);
    case 5: return Array.from({ length: r.int(0, 6) }, () => value(r, depth + 1));
    case 6: { const o = {}; for (let i = r.int(0, 5); i > 0; i--) Object.defineProperty(o, r.pick(['a', 'name', 'status', 'mount', 'used', '__proto__', 'constructor', 'pid', 'cpu']), { value: value(r, depth + 1), enumerable: true, writable: true, configurable: true }); return o; }
    default: return String.fromCharCode(...Array.from({ length: r.int(0, 40) }, () => r.int(0, 0xffff)));
  }
}

// Структурная мутация: заменить/удалить/раздуть случайное поле на любой глубине
export function mutate(r, input, rounds = 3) {
  const copy = structuredClone(input);
  for (let i = 0; i < rounds; i++) {
    const path = []; let node = copy;
    while (node && typeof node === 'object' && r.next() < 0.7) {
      const keys = Object.keys(node); if (!keys.length) break;
      const key = r.pick(keys); path.push([node, key]); node = node[key];
    }
    const [parent, key] = path.at(-1) ?? [null, null];
    if (!parent) continue;
    const op = r.int(0, 3);
    // defineProperty: ключ «__proto__» становится обычным полем, как после JSON.parse
    if (op === 0) Object.defineProperty(parent, key, { value: value(r), enumerable: true, writable: true, configurable: true });
    else if (op === 1) delete parent[key];
    else if (op === 2 && Array.isArray(parent[key])) parent[key] = Array.from({ length: r.int(50, 400) }, () => structuredClone(parent[key][0] ?? value(r)));
    else parent[key] = r.pick(NASTY);
  }
  return copy;
}

// Байтовые мутации пакета: bit flip, усечение, вставка, перезапись
export function mutateBytes(r, buf) {
  let b = Buffer.from(buf);
  for (let i = r.int(1, 4); i > 0; i--) {
    const op = r.int(0, 3), at = r.int(0, Math.max(0, b.length - 1));
    if (op === 0 && b.length) b[at] ^= 1 << r.int(0, 7);
    else if (op === 1) b = b.subarray(0, at);
    else if (op === 2) b = Buffer.concat([b.subarray(0, at), Buffer.from(Array.from({ length: r.int(1, 64) }, () => r.int(0, 255))), b.subarray(at)]);
    else if (b.length) b[at] = r.pick([0, 0xff, 0x7f, 0x80, 0x0a]);
  }
  return b;
}

export const ITERATIONS = Math.max(1, Number(process.env.FUZZ_ITERATIONS) || 2000);
// Явно заданный FUZZ_ITERATIONS (ночной прогон) снимает облегчённые лимиты для медленных целей
export const LONG_RUN = Boolean(Number(process.env.FUZZ_ITERATIONS));
export const SEED = Number(process.env.FUZZ_SEED) || 0x5eed;

// Ни одного управляющего символа (кроме \n и \t, где они разрешены) в строках результата
export function walkStrings(value, fn, at = '$') {
  if (typeof value === 'string') return fn(value, at);
  if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) walkStrings(v, fn, `${at}.${k}`);
}
