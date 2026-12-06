# Фаззинг сетевых входов

Всё, что приходит из сети, — недоверенный ввод: пакеты агентов, ответы A2S/RCON/экспортеров,
крэш-репорты игровых клиентов (их ключ публичный), архивы при восстановлении.
`test/fuzz.test.mjs` гоняет по каждому парсеру случайные и мутированные входы.

Инвариант: на любом мусоре — только ожидаемая ошибка (`InputError` / `Error`), без TypeError,
зависаний, «грязных» строк (управляющие, bidi-override U+202E и невидимые символы) и без 500 по HTTP.

```sh
node --test test/fuzz.test.mjs                                   # коротко, как в CI
FUZZ_ITERATIONS=200000 FUZZ_SEED=42 node --test test/fuzz.test.mjs  # долго, свой seed
```

Ночной прогон — `.github/workflows/fuzz.yml`, seed = номер запуска (видно в логе).
Упавший прогон воспроизводится тем же `FUZZ_SEED`.

Цели: `sanitizeMetrics`/`resultFromMetrics`, `verify`, `parseInfo` (A2S), `sanitizeServerStats`,
`sanitizeCrash`/`fingerprint`, `parsePrometheus`/`parseTick`, `sanitizeLogs` + FTS-поиск, `untar`,
и HTTP `/api/ingest` с корректной подписью и мусорным телом.

Находки первого прогона (исправлены):
- bidi-override и невидимые символы проходили в имена служб, логи, A2S и крэши — подмена текста в панели/Telegram;
- ReDoS в чистке e-mail из крэш-репорта: `a.a.a.…` давал квадратичный перебор (~0,1 с CPU на запрос с публичным ключом).
