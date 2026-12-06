# Конфиг сервера (инвентарь хоста)

Окно хоста в Command Deck → секция **«Конфиг сервера»**: ОС и ядро, CPU, RAM/swap, тома, сетевые адреса,
снимок важных настроек безопасности с подсветкой рисков и история изменений.

## Как работает

- Агент собирает инвентарь **раз в час**, отправляет **при изменении или раз в 6 ч** (как список пакетов для CVE).
  Выключить: `AGENT_INVENTORY=0`.
- Хаб хранит последнюю версию и до 30 записей истории (`settings`, ключ `inventory:<id>`), в историю проверок инвентарь не пишет.
- Первый снимок — эталон. О **новом** риске (например, включили `PasswordAuthentication yes`) приходит оповещение
  в каналы хоста; прочие изменения (ядро, адреса, тома) видны в истории окна.
- API: `GET /api/monitors/:id/inventory` — роль **operator** и выше (внутренние адреса и слабые места настроек — карта для атакующего).

## Что уходит с хоста

Только allowlist (`lib/inventory.mjs`, `SETTINGS`), значения — перечислимые (`yes/no`, `on/off`, число).
Содержимое конфигов, ключи, пароли, командные строки **не передаются**: разбор делает агент на хосте.

| Linux | Windows |
|---|---|
| sshd: PermitRootLogin, PasswordAuthentication, KbdInteractiveAuthentication, PermitEmptyPasswords, PubkeyAuthentication, X11Forwarding, MaxAuthTries, Port | RDP включён, NLA, SMBv1, UAC, автообновления (политика NoAutoUpdate), BitLocker системного диска |
| unattended-upgrades, NTP (`timedatectl`), ASLR, ip_forward, AppArmor/SELinux | sshd (если `C:\ProgramData\ssh\sshd_config` читается) |

sshd разбирается по правилам sshd: побеждает **первое** значение, `Include` подставляется на месте, после первого `Match`
глобальные настройки кончаются, незаданные ключи = умолчания OpenSSH 9.x.

## Ограничения

- `/etc/ssh/sshd_config.d/50-cloud-init.conf` в облачных образах имеет права `0600` — агент (DynamicUser) его не прочитает,
  снимок помечается **«SSH конфиг прочитан частично»**. Решение: помощник `stackwatch-fim` (CAP_DAC_READ_SEARCH)
  кладёт разобранные ключи sshd в свой манифест, агент берёт их оттуда.
- Интерфейсы контейнеров и WSL (`veth*`, `br-*`, `docker0`, `vEthernet (WSL…)`) не учитываются — иначе история превращается в шум.
  На Windows — только IPv4 (IPv6 privacy-адреса меняются ежедневно).
- BitLocker на Windows читается через свойство оболочки (агент — LOCAL SERVICE, `Get-BitLockerVolume` требует админа);
  если значение недоступно — `unknown`.
