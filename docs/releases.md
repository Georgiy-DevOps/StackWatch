# Подписанные релизы

Аналогия: подпись патча в лаунчере игры. CDN (GitHub, хаб) может раздать что угодно, но клиент
ставит только то, что подписано ключом студии. Ключ создаётся **один раз**; дальше каждый релиз
подписывает CI, а ты только подтверждаешь его кнопкой.

## Что публикуется

Тег `vX.Y.Z` на коммите из `main` запускает `.github/workflows/release.yml`. В GitHub Release:

| Файл | Зачем |
|---|---|
| `agent.mjs` + `agent.mjs.minisig` | агент и его подпись (`file=agent.mjs version=<VERSION агента>`) |
| `release.json` + `release.json.minisig` | версия релиза, полный SHA коммита и SHA-256 агента; подпись `file=release.json version=X.Y.Z commit=<sha>` |
| attestation (SLSA provenance) | доказывает, что файлы собраны этим workflow из этого коммита |

Хаб ставит только коммит из подписанного `release.json`, агенты — только подписанный `agent.mjs`
(см. [auto-update.md](auto-update.md)).

Версия релиза (тег) и `VERSION` агента независимы: релиз без изменений агента не трогает хосты.
CI откажется подписывать, если `agent.mjs` изменился, а `VERSION` в нём не повышена.

## Один раз: ключ подписи (Windows, PowerShell)

Один ключ minisign можно использовать и для StackWatch, и для Gate: подписи не перепутать,
у них разные trusted comment (`file=release.json …` / `gate-manifest …`). Цена — общий риск:
утечка ключа затрагивает оба проекта.

1. Поставь minisign и открой PowerShell заново:
   ```powershell
   winget install jedisct1.minisign
   ```
2. Создай ключ (`-W` — без пароля, ключ защищает секрет GitHub):
   ```powershell
   cd "$HOME\Documents"; minisign -G -W -p release.pub -s release.key
   ```
   Вторая строка `release.pub` (`RW...`) — публичный ключ. Её можно прислать в чат: я добавлю её
   в `deploy/release/stackwatch-release.pub` (и в Gate) отдельным PR.
3. Скопируй закрытый ключ в буфер обмена:
   ```powershell
   Get-Content "$HOME\Documents\release.key" -Raw | Set-Clipboard
   ```
4. Открой https://github.com/Georgiy-DevOps/StackWatch/settings/environments/new
   - Name: `release` → **Configure environment**;
   - **Required reviewers**: отметь, добавь себя (`Georgiy-DevOps`) → Save protection rules;
   - **Deployment branches and tags** → *Selected branches and tags* → **Add deployment branch or tag rule** → *Ref type: Tag*, шаблон `v*`;
   - **Environment secrets** → **Add environment secret**: имя `MINISIGN_SECRET_KEY`, значение — вставь из буфера (Ctrl+V).

   То же окружение и секрет — в Gate: https://github.com/Georgiy-DevOps/Gate/settings/environments/new
5. Сохрани ключ офлайн (вставь его из буфера в менеджер паролей), затем удали с диска и очисти буфер:
   ```powershell
   Remove-Item "$HOME\Documents\release.key"; Set-Clipboard -Value ' '
   ```
6. Включи на GitHub 2FA с passkey/ключом, если ещё нет: https://github.com/settings/security

Альтернатива без minisign: `deploy/release/keygen.mjs` (нужен Node.js) делает PEM-ключ — CI
принимает и его в том же секрете `MINISIGN_SECRET_KEY`, но для Gate он не подходит.

## Выпуск

Скажи в чате «выпусти vX.Y.Z», и я поставлю тег. Или сам:
```sh
git tag v2.5.0 origin/main && git push origin v2.5.0
```
Дальше Actions → `release` → **Review deployments** → отметь `release` → **Approve and deploy**.
Без подтверждения релиз не подпишется и не опубликуется.

## Ручная проверка

```sh
node deploy/release/release.mjs verify <каталог со скачанными файлами релиза>
gh attestation verify agent.mjs -R Georgiy-DevOps/StackWatch
```

## Модель угроз

- **Взлом GitHub-аккаунта или подмена файлов в Release.** Без закрытого ключа валидный манифест не сделать.
  Подложить новый ключ тоже не выйдет: хаб и хосты проверяют ключом, закреплённым у себя
  (`/etc/stackwatch/release.pub`, `/etc/stackwatch-agent/release.pub`), а не тем, что лежит в репозитории.
- **Взлом аккаунта + релиз через CI.** Тут подпись не спасает: CI подпишет что угодно. Защита —
  ручное подтверждение окружения `release`, 2FA на GitHub и выключатель `AUTO_UPDATE=0`.
- **Утечка `MINISIGN_SECRET_KEY`.** Самый ценный секрет: лежит только в окружении `release`, job `check`
  (тесты, код из PR) его не видит. При утечке: выключи автообновление на хабе, создай новый ключ и
  перезакрепи его на хабе и хостах вручную (`--pubkey`); старые релизы считай недоверенными.
- **Откат (replay старого подписанного релиза).** CI не публикует тег старше последнего релиза,
  хаб и агенты помнят максимальную установленную версию и не ставят меньшую.
- **Отравление actions и зависимостей.** Actions закреплены по SHA, npm-зависимостей у релиза нет.
- **Инъекция через имя тега.** Тег проверяется регуляркой, `${{ }}` в shell не подставляется.
- Ограничение: атакующий в сети может не отдавать новые релизы («заморозка»). Подпись от этого не защищает.
