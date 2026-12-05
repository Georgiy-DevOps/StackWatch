// Прогноз заполнения дисков.
//
// Интуиция: как полоска «загрузка уровня» — по скорости роста за последние сутки
// оцениваем, когда она дойдёт до 100%. Линейная регрессия по 10-минутным средним,
// только после последней «уборки» (резкого падения занятости), с оценкой качества R².
//
// Данные — из уже санитизированных метрик (lib/ingest.mjs): mount ≤128 символов, used 0..100.

export const FORECAST_WINDOW_MS = 24 * 3600000;
const BUCKET_MS = 600000;
const MIN_POINTS = 6, MIN_SPAN_MS = 2 * 3600000, CLEANUP_DROP = 5, MIN_SLOPE = 0.05;

// points: [{ ts, used }] по возрастанию времени. Возвращает null, если данных мало.
export function fitDisk(points, warn = 90) {
  if (!Array.isArray(points) || points.length < MIN_POINTS) return null;
  // Берём хвост после последней уборки: иначе удаление логов «ломает» тренд
  let start = 0;
  for (let i = 1; i < points.length; i++) if (points[i - 1].used - points[i].used >= CLEANUP_DROP) start = i;
  const p = points.slice(start);
  const last = p.at(-1), current = last.used;
  if (p.length < MIN_POINTS || last.ts - p[0].ts < MIN_SPAN_MS) return { used: current, trend: 'unknown', samples: p.length };
  // МНК по часам относительно первой точки (числа небольшие — без потери точности)
  const xs = p.map(v => (v.ts - p[0].ts) / 3600000), ys = p.map(v => v.used);
  const n = xs.length, mx = xs.reduce((a, b) => a + b) / n, my = ys.reduce((a, b) => a + b) / n;
  let sxy = 0, sxx = 0, syy = 0;
  for (let i = 0; i < n; i++) { sxy += (xs[i] - mx) * (ys[i] - my); sxx += (xs[i] - mx) ** 2; syy += (ys[i] - my) ** 2; }
  if (!sxx) return { used: current, trend: 'unknown', samples: n };
  const slope = sxy / sxx, r2 = syy ? (sxy * sxy) / (sxx * syy) : 0;
  const round = v => Math.round(v * 100) / 100;
  if (slope < MIN_SLOPE) return { used: current, trend: 'stable', slope_per_hour: round(slope), r2: round(r2), samples: n };
  // Оцениваем от текущего значения, а не от линии: так прогноз не «отстаёт» после скачка
  const eta = h => h <= 0 ? 0 : round(h);
  return { used: current, trend: 'growing', slope_per_hour: round(slope), r2: round(r2), samples: n,
    eta_full_hours: eta((100 - current) / slope), eta_warn_hours: current >= warn ? 0 : eta((warn - current) / slope) };
}

// Прогноз по всем томам одного сервера. SQLite сам усредняет в 10-минутные корзины.
export function diskForecasts(store, m, now = Date.now()) {
  const from = now - FORECAST_WINDOW_MS;
  const rows = store.db.prepare(`SELECT CAST(ts/? AS INTEGER) bucket, json_extract(d.value,'$.mount') mount, AVG(json_extract(d.value,'$.used')) used, MAX(json_extract(d.value,'$.total_gb')) total_gb
    FROM checks, json_each(checks.metrics,'$.disks') d
    WHERE monitor_id=? AND ts>=? AND ts<=? AND metrics IS NOT NULL AND suppressed=0 AND json_type(checks.metrics,'$.disks')='array'
    GROUP BY bucket, mount ORDER BY bucket`).all(BUCKET_MS, m.id, from, now);
  const byMount = new Map();
  for (const r of rows) {
    if (typeof r.mount !== 'string' || typeof r.used !== 'number') continue;
    if (!byMount.has(r.mount)) { if (byMount.size >= 32) continue; byMount.set(r.mount, { points: [], total_gb: null }); }
    const v = byMount.get(r.mount); v.points.push({ ts: r.bucket * BUCKET_MS, used: r.used }); if (typeof r.total_gb === 'number') v.total_gb = r.total_gb;
  }
  const out = [];
  for (const [mount, v] of byMount) {
    const f = fitDisk(v.points, m.disk_warn ?? 90);
    if (f) out.push({ mount, total_gb: v.total_gb, ...f });
  }
  return out.sort((a, b) => (a.eta_full_hours ?? Infinity) - (b.eta_full_hours ?? Infinity));
}

export const etaText = hours => hours < 1 ? 'меньше часа' : hours < 48 ? `~${Math.round(hours)} ч` : `~${Math.round(hours / 24)} дн`;
