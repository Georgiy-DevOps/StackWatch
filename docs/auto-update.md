# Автообновление хаба и агентов

**Интуитивно:** как лаунчер игры с подписанными патчами. Студия (CI) подписывает патч, сервер и
клиенты ставят только подписанное, а сломанный патч откатывается сам.

**Главный риск:** автообновление — канал доставки кода сразу на хаб и все хосты. Защита:
подпись ключом, которого нет на хабе ([releases.md](releases.md)), ручное подтверждение релиза
в окружении `release`, 2FA на GitHub, ночное окно и выключатели.

Пока ключ не создан и не закреплён, автообновление ничего не делает: установщик таймера
откажется ставиться без публичного ключа.

## Хаб

Раз в сутки в окно обслуживания (по умолчанию 04:00 + до 20 минут случайно, время сервера)
`stackwatch-hub-update.timer`:

1. скачивает `release.json` последнего релиза и его подпись с GitHub; проверяет закреплённым ключом
   `/etc/stackwatch/release.pub` в контейнере без сети; версия должна быть строго новее установленной;
2. берёт тег из git и сверяет, что он указывает ровно на коммит из подписанного манифеста;
3. собирает новый образ, пока старый работает (ошибка сборки — хаб не трогается);
4. останавливает приложение, делает бэкап тома с данными в `/var/backups/stackwatch` (хранит 3 последних), запускает новую версию;
5. проверяет `/healthz` (движок тикает); нет — возвращает данные из бэкапа, прежний образ и коммит,
   а версию помечает неудачной и больше не ставит ночью.

host nginx не трогается. Журнал: `journalctl -u stackwatch-hub-update -n 50`.

### Установка (один раз, на хабе)

После того как ключ создан и PR с публичным ключом смержен:

```sh
cd /opt/stackwatch && sudo git fetch -q --depth 1 origin main && sudo git checkout -q FETCH_HEAD && sudo bash deploy/update/install-hub-updater.sh --time 01:00 --now
```

`--time 01:00` — начало окна по времени сервера (на UTC-сервере это 04:00 МСК). `--now` сразу
обновляет хаб до последнего релиза, и с этого момента хаб раздаёт агентам подпись.

### Управление

| Что | Команда |
|---|---|
| Что вышло и что стоит | `sudo stackwatch-hub-update --check` |
| Обновить сейчас | `sudo stackwatch-hub-update --now` |
| Выключить ночное обновление | `sudo sed -i 's/^AUTO_UPDATE=.*/AUTO_UPDATE=0/' /etc/stackwatch/update.env` |
| Включить обратно | `sudo sed -i 's/^AUTO_UPDATE=.*/AUTO_UPDATE=1/' /etc/stackwatch/update.env` |
| Удалить таймер | `sudo systemctl disable --now stackwatch-hub-update.timer` |

### Ручное восстановление данных из бэкапа

```sh
cd /opt/stackwatch && sudo docker compose --env-file .env.production -f compose.production.yaml -f compose.nginx.yaml stop pulsewatch
sudo docker run --rm --network none -v stackwatch_pulsewatch-data:/data -v /var/backups/stackwatch:/b:ro --entrypoint sh stackwatch-rollback:prev -c 'find /data -mindepth 1 -delete && tar xzpf /b/<файл бэкапа> -C /data'
sudo docker compose --env-file .env.production -f compose.production.yaml -f compose.nginx.yaml up -d
```

### Модель угроз хаба

- Подменённый релиз или файлы на GitHub → подпись не сходится, обновления нет.
- Тег перевесили на другой коммит → коммит не совпадает с подписанным манифестом, обновления нет.
- Старый подписанный релиз (replay) → версия не новее `/var/lib/stackwatch-update/max_version`.
- Проверяльщик работает в контейнере `--network none --read-only --cap-drop ALL` от nobody; JSON
  разбирается только после проверки подписи.
- Сам апдейтер — root (доступ к docker). Он обновляется только из подписанного релиза; ключ и
  systemd-юниты меняет только установщик.
- Ограничение: атакующий в сети может не отдавать новые релизы («заморозка»).

## Агенты

Раз в сутки после окна хаба (02:30 + до часа случайно, время хоста) отдельный помощник:

1. берёт у хаба `/agent.mjs.minisig` и сравнивает версию с установленной (код не качается, если обновлять нечего);
2. скачивает `/agent.mjs`, проверяет подпись **закреплённым на хосте** ключом (не тем, что отдаёт хаб)
   и запрет отката (`release.version`);
3. `node --check`, атомарная замена (прежняя версия остаётся `agent.prev.mjs`), перезапуск агента;
4. через 20 секунд проверяет, что агент жив и не перезапускается; нет — возвращает прежний файл
   и больше не ставит эту версию.

Сам агент свой файл менять не может: его песочница (DynamicUser, `ProtectSystem=strict`, без
capabilities) не ослаблена. Обновляет отдельный короткоживущий юнит `stackwatch-agent-update`:
root без лишних возможностей (`CapabilityBoundingSet=CAP_SYS_ADMIN` — только для `systemctl try-restart`),
писать может лишь в `/opt/stackwatch-agent` и `/etc/stackwatch-agent`, ключ push не получает.
На Windows — задача `StackWatch Agent Update` от SYSTEM.

Помощник ставится только при подписанной установке (есть закреплённый ключ).

### Включить на уже установленном агенте (Linux)

Когда хаб уже обновился на подписанный релиз (раздаёт `/agent.mjs.minisig`), переустанови агент
с ключом из репозитория. Адрес, ID и ключ push установщик возьмёт из текущей установки (на вопрос
о ключе просто нажми Enter):

```sh
curl -fsSL --proto '=https' https://<домен хаба>/install/linux.sh -o install.sh && sudo bash install.sh --pubkey "$(curl -fsSL https://raw.githubusercontent.com/Georgiy-DevOps/StackWatch/main/deploy/release/stackwatch-release.pub | tail -1)"
```

Если ставил агент с `--runbooks`, добавь их в команду снова. Ключ берётся из репозитория на GitHub,
а не с хаба: так взлом хаба не подменит ключ.

### Управление агентом

| Что | Команда |
|---|---|
| Проверить и обновить сейчас | `sudo systemctl start stackwatch-agent-update && journalctl -u stackwatch-agent-update -n 20` |
| Выключить | `sudo sed -i 's/^AGENT_AUTO_UPDATE=.*/AGENT_AUTO_UPDATE=0/' /etc/stackwatch-agent/agent.env` |
| Windows: обновить сейчас | `Start-ScheduledTask -TaskName 'StackWatch Agent Update'` |
| Windows: выключить | `Disable-ScheduledTask -TaskName 'StackWatch Agent Update'` |

### Модель угроз агентов

- Взломанный хаб отдаёт свой `agent.mjs` → подпись не сходится с закреплённым ключом, обновления нет.
- Хаб отдаёт старый подписанный агент с известной уязвимостью → запрет отката.
- Ответы хаба ограничены по размеру (4 КБ подпись, 4 МБ код), редиректы запрещены, только https.
- Сломанный, но подписанный релиз → агент не держится, помощник возвращает прежний файл.

## Тесты

- агент: `node --test test/agent-self-update.test.mjs` (настоящий процесс агента против локального хаба);
- хаб: `sudo bash test/hub-update-e2e.sh` — на настоящем Docker: обновление с сохранением данных,
откат сломанного релиза (данные возвращаются из бэкапа), подмена коммита, replay, испорченный манифест.
