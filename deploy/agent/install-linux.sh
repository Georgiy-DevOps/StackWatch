#!/usr/bin/env bash
# Установка push-агента StackWatch на Linux (systemd). Проверено на Ubuntu 24.04.
#
#   curl -fsSL --proto '=https' https://<домен>/install/linux.sh -o install.sh
#   less install.sh                                   # прочитайте перед запуском
#   sudo bash install.sh --url https://<домен> --id <MONITOR_ID> [--services nginx,ssh] [--interval 30]
#   sudo bash install.sh                              # без аргументов: адрес, ID и ключ спросит сам
#
# Ключ спрашивается интерактивно (не попадает в историю shell и в `ps`),
# либо читается из stdin: sudo bash install.sh ... < push.key
#
# Модель безопасности:
#  - агент работает под DynamicUser (временный непривилегированный UID), без capabilities;
#  - ключ лежит в /etc/stackwatch-agent/push.key (root, 0600) и отдаётся сервису через LoadCredential —
#    сам процесс агента не может прочитать файл напрямую, только свою копию в $CREDENTIALS_DIRECTORY;
#  - входящих портов нет: агент только отправляет HTTPS-запросы на сервер.
set -euo pipefail
umask 077
trap 'echo "Установка остановлена, см. ошибку выше." >&2' ERR

url='' id='' svc='' interval=30 agent_file=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) url=$2; shift 2;;
    --id) id=$2; shift 2;;
    --services) svc=$2; shift 2;;
    --interval) interval=$2; shift 2;;
    --agent-file) agent_file=$2; shift 2;;   # локальный agent.mjs вместо загрузки с сервера
    *) echo "Неизвестный аргумент: $1" >&2; exit 1;;
  esac
done

[[ $(id -u) == 0 ]] || { echo 'Запустите через sudo.' >&2; exit 1; }
# Недостающие параметры спрашиваем интерактивно: не нужно вручную подставлять плейсхолдеры в команду
if [[ -t 0 ]]; then
  [[ -n "$url" ]] || read -rp 'Адрес панели (https://...): ' url
  [[ -n "$id" ]] || read -rp 'ID проверки (из окна «Подключите хост» в панели): ' id
fi
url=${url%/}
[[ -d /run/systemd/system ]] || { echo 'Нужен Linux с systemd.' >&2; exit 1; }
# Строгая проверка всех значений: они попадут в EnvironmentFile и unit-файл
[[ "$url" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] || { echo '--url: https://домен без пути и слеша в конце.' >&2; exit 1; }
[[ "$id" =~ ^[a-f0-9-]{36}$ ]] || { echo '--id: UUID проверки из панели.' >&2; exit 1; }
[[ -z "$svc" || "$svc" =~ ^[A-Za-z0-9_.@:,-]{1,2048}$ ]] || { echo '--services: имена через запятую.' >&2; exit 1; }
[[ "$interval" =~ ^[0-9]{2,4}$ ]] || { echo '--interval: секунды, 10..3600.' >&2; exit 1; }

if [[ -t 0 ]]; then read -rsp 'Ключ push-агента (64 hex, ввод скрыт): ' key; echo >&2
else read -r key; fi
[[ "$key" =~ ^[a-f0-9]{64}$ ]] || { echo 'Ключ должен быть 64 hex-символа.' >&2; exit 1; }

root=/opt/stackwatch-agent conf=/etc/stackwatch-agent unit=/etc/systemd/system/stackwatch-agent.service
install -d -m 755 "$root"
install -d -m 700 "$conf"

fetch() { curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 "$1" -o "$2"; }
command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl; }

# --- Node.js 24: системный или изолированный официальный с закреплённым SHA-256 ---
node_bin=''
if command -v node >/dev/null && node -e 'process.exit(+process.versions.node.split(".")[0] >= 24 ? 0 : 1)' 2>/dev/null; then
  node_bin=$(readlink -f "$(command -v node)")
fi
if [[ -z "$node_bin" ]]; then
  case "$(uname -m)" in x86_64) arch=x64;; aarch64|arm64) arch=arm64;; *) echo 'Поддерживаются x86_64 и aarch64.' >&2; exit 1;; esac
  command -v xz >/dev/null || apt-get install -y -qq xz-utils
  # Те же версия и хэши, что в deploy/linux-bootstrap.sh (проверены по подписанному SHASUMS256.txt.asc)
  node_version=v24.22.2
  case "$arch" in
    x64) node_sha=48cc0e21e048790e54c0cf5749c2725005313d652651c40b7a21feb9697aaf75;;
    arm64) node_sha=eb187837a2230d4047161ac0be008584e16b46f726e9c9490ee35dc6b17d9ba8;;
  esac
  archive="node-$node_version-linux-$arch.tar.xz"
  install -d -m 755 "$root/runtime"
  fetch "https://nodejs.org/dist/$node_version/$archive" "$root/runtime/$archive"
  (cd "$root/runtime" && printf '%s  %s\n' "$node_sha" "$archive" | sha256sum -c - >&2)
  tar --no-same-owner -xJf "$root/runtime/$archive" -C "$root/runtime" && rm -f "$root/runtime/$archive"
  chmod -R a+rX "$root/runtime/${archive%.tar.xz}"
  ln -sfn "$root/runtime/${archive%.tar.xz}" "$root/runtime/node"
  node_bin="$root/runtime/node/bin/node"
fi

# --- Код агента ---
if [[ -n "$agent_file" ]]; then cp "$agent_file" "$root/agent.new.mjs"
else fetch "$url/agent.mjs" "$root/agent.new.mjs"; fi
"$node_bin" --check "$root/agent.new.mjs"
install -m 644 -o root -g root "$root/agent.new.mjs" "$root/agent.mjs" && rm -f "$root/agent.new.mjs"

# --- Конфигурация и ключ ---
printf '%s' "$key" > "$conf/push.key"; chmod 600 "$conf/push.key"; unset key
cat > "$conf/agent.env" <<ENV
STACKWATCH_URL=$url
MONITOR_ID=$id
PUSH_INTERVAL=$interval
AGENT_SERVICES=$svc
ENV
chmod 600 "$conf/agent.env"

cat > "$unit" <<UNIT
# Managed by StackWatch push-agent installer
[Unit]
Description=StackWatch push agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
# Чтение журнала для подсчёта неудачных входов SSH (только чтение; отключается AGENT_SECURITY=0)
SupplementaryGroups=systemd-journal
EnvironmentFile=$conf/agent.env
LoadCredential=push_key:$conf/push.key
ExecStart=$node_bin $root/agent.mjs
Restart=always
RestartSec=10
# --- песочница: агенту нужны только чтение /proc, statfs, systemctl (D-Bus) и исходящий HTTPS ---
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
# Запрещённый вызов возвращает EPERM, а не убивает процесс: Node при старте поднимает RLIMIT_NOFILE (setrlimit),
# и жёсткий запрет @resources ронял бы агента по SIGSYS в бесконечный рестарт
SystemCallErrorNumber=EPERM
MemoryMax=160M
TasksMax=64
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 "$unit"

# --- Помощник контроля целостности (HIDS-lite) ---
# Агент без root не видит /root/.ssh, ~/.ssh (0700) и /etc/sudoers.d. Помощник раз в 10 минут
# хеширует фиксированный список путей и пишет манифест в /run/stackwatch-fim (только пути и хеши).
# Привилегия одна — CAP_DAC_READ_SEARCH (чтение в обход прав), сети нет вовсе (PrivateNetwork),
# писать может только в свой RuntimeDirectory. Отключить: SW_FIM_HELPER=0.
if [[ "${SW_FIM_HELPER:-1}" != 0 ]]; then
cat > /etc/systemd/system/stackwatch-fim.service <<UNIT
# Managed by StackWatch push-agent installer
[Unit]
Description=StackWatch file integrity snapshot
[Service]
Type=oneshot
DynamicUser=yes
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
RuntimeDirectory=stackwatch-fim
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
ExecStart=$node_bin $root/agent.mjs --fim-manifest /run/stackwatch-fim/manifest.json
UMask=0022
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
MemoryMax=128M
UNIT
cat > /etc/systemd/system/stackwatch-fim.timer <<UNIT
# Managed by StackWatch push-agent installer
[Unit]
Description=StackWatch file integrity snapshot (every 10 min)
[Timer]
OnBootSec=1min
OnUnitActiveSec=10min
RandomizedDelaySec=30s
[Install]
WantedBy=timers.target
UNIT
chmod 644 /etc/systemd/system/stackwatch-fim.service /etc/systemd/system/stackwatch-fim.timer
fi

systemctl daemon-reload
if [[ "${SW_FIM_HELPER:-1}" != 0 ]]; then systemctl enable --now stackwatch-fim.timer >/dev/null && systemctl start stackwatch-fim.service || echo 'Помощник целостности не запустился: journalctl -u stackwatch-fim -n 20' >&2; fi
systemctl enable --now stackwatch-agent.service >/dev/null
systemctl restart stackwatch-agent.service
sleep 5
if systemctl is-active --quiet stackwatch-agent.service; then
  echo 'Агент запущен. Через ~30 с хост появится в панели как «на связи».'
  echo 'Логи: journalctl -u stackwatch-agent -f'
else
  echo 'Агент не запустился: journalctl -u stackwatch-agent -n 30' >&2; exit 1
fi
