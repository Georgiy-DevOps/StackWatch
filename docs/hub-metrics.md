# Метрики хаба, предупреждения и heartbeat

Три слоя «кто сторожит сторожа»:

1. **`watchdog.mjs`** (уже был) — отдельная машина опрашивает `/healthz` и шлёт алерт в Telegram, если хаб упал.
   Теперь он ещё сообщает о **предупреждениях**: хаб жив, но что-то тихо сломалось.
2. **`HEARTBEAT_URL`** — dead man's switch во внешнем сервисе (healthchecks.io, Uptime Kuma push).
   Хаб пингует URL, только пока исправен; тишина = тревога. Работает, даже если упала и машина наблюдателя.
3. **`/metrics`** — Prometheus-метрики самого хаба для графиков и своих правил.

## Предупреждения (`/healthz` → `warnings`)

| Код | Что значит |
|---|---|
| `outbox_failed:N` | N уведомлений исчерпали попытки — вы не узнаете об инцидентах |
| `outbox_stuck` | очередь не разбирается дольше 15 минут |
| `backup_stale` / `backup_failed` | копия старше 2×BACKUP_HOURS+1 ч / последняя не удалась |
| `db_large` | база больше `DB_WARN_MB` (по умолчанию 1024) |
| `ingest_rejections` | >50 % пакетов агентов за 5 минут отклонено: перебор ключей, сбитые часы, старый агент |

`/healthz` при предупреждениях остаётся 200: «хаб упал» и «хаб требует внимания» — разные алерты.

## Метрики

`stackwatch_up`, `stackwatch_engine_tick_lag_seconds`, `stackwatch_monitors{state}`,
`stackwatch_ingest_requests_total{result}`, `stackwatch_ingest_duration_seconds` (histogram),
`stackwatch_db_bytes`, `stackwatch_outbox_{pending,failed,oldest_age_seconds}`,
`stackwatch_backup_last_success_timestamp_seconds`, `stackwatch_watchdog_last_seen_timestamp_seconds`.

```sh
curl -H "Authorization: Bearer $HEALTH_TOKEN" https://hub/metrics
```

## Безопасность

- `/metrics` закрыт тем же ключом наблюдателя, что и `/healthz` (только чтение, без данных хостов и секретов).
- `HEARTBEAT_URL`: только https, без логина в URL, без редиректов; URL не логируется (секрет — в пути).
- Наблюдатель принимает от хаба только коды предупреждений по строгому шаблону — текст алерта формирует сам.
