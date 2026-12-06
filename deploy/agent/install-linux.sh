#!/usr/bin/env bash
# Установка push-агента StackWatch на Linux (systemd). Проверено на Ubuntu 24.04.
#
#   curl -fsSL --proto '=https' https://<домен>/install/linux.sh -o install.sh
#   less install.sh                                   # прочитайте перед запуском
#   sudo bash install.sh --url https://<домен> --id <MONITOR_ID> [--services nginx,ssh] [--interval 30]
#   sudo bash install.sh                              # без аргументов: адрес, ID и ключ спросит сам
#   ... --pubkey 'RWQ...'                             # публичный ключ релизов из репозитория (рекомендуется)
#
# Ключ спрашивается интерактивно (не попадает в историю shell и в `ps`),
# либо читается из stdin: sudo bash install.sh ... < push.key
#
# Модель безопасности:
#  - агент работает под DynamicUser (временный непривилегированный UID), без capabilities;
#  - ключ лежит в /etc/stackwatch-agent/push.key (root, 0600) и отдаётся сервису через LoadCredential —
#    сам процесс агента не может прочитать файл напрямую, только свою копию в $CREDENTIALS_DIRECTORY;
#  - входящих портов нет: агент только отправляет HTTPS-запросы на сервер;
#  - agent.mjs проверяется по подписи minisign (Ed25519). Публичный ключ закрепляется при первой
#    установке в /etc/stackwatch-agent/release.pub: дальше неподписанный или старый (откат) агент не встанет.
set -euo pipefail
umask 077
trap 'echo "Установка остановлена, см. ошибку выше." >&2' ERR
runbooks=''   # --runbooks restart-nginx=nginx.service,restart-app=app.service (docs/runbooks.md)

url='' id='' svc='' interval=30 agent_file='' pubkey='' allow_unsigned=0 auto_update=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) url=$2; shift 2;;
    --id) id=$2; shift 2;;
    --services) svc=$2; shift 2;;
    --runbooks) runbooks=$2; shift 2;;
    --interval) interval=$2; shift 2;;
    --agent-file) agent_file=$2; shift 2;;   # локальный agent.mjs вместо загрузки с сервера
    --pubkey) pubkey=$2; shift 2;;           # публичный ключ релизов (строка base64 из stackwatch-release.pub)
    --allow-unsigned) allow_unsigned=1; shift;; # явно разрешить неподписанный агент (не рекомендуется)
    --no-auto-update) auto_update=0; shift;;   # не обновлять агент автоматически (docs/auto-update.md)
    *) echo "Неизвестный аргумент: $1" >&2; exit 1;;
  esac
done

[[ $(id -u) == 0 ]] || { echo 'Запустите через sudo.' >&2; exit 1; }
# Недостающие параметры спрашиваем интерактивно: не нужно вручную подставлять плейсхолдеры в команду
# Переустановка (например, чтобы включить подпись и автообновление): адрес, ID и ключ берём из текущей установки
old_env=/etc/stackwatch-agent/agent.env
if [[ -f "$old_env" ]]; then
  [[ -n "$url" ]] || url=$(sed -n 's/^STACKWATCH_URL=//p' "$old_env")
  [[ -n "$id" ]] || id=$(sed -n 's/^MONITOR_ID=//p' "$old_env")
  [[ -n "$svc" ]] || svc=$(sed -n 's/^AGENT_SERVICES=//p' "$old_env")
fi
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

old_key=/etc/stackwatch-agent/push.key
if [[ -t 0 ]]; then
  if [[ -s "$old_key" ]]; then read -rsp 'Ключ push-агента (Enter — оставить текущий): ' key; else read -rsp 'Ключ push-агента (64 hex, ввод скрыт): ' key; fi
  echo >&2
else read -r key || true; fi
[[ -z "$key" && -s "$old_key" ]] && key=$(cat "$old_key")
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

# --- Проверка подписи (minisign, Ed25519 + BLAKE2b) ---
# Откуда берём публичный ключ, по убыванию доверия:
#   1) --pubkey (из репозитория/релиза — канал, независимый от хаба);
#   2) ключ, закреплённый при прошлой установке (TOFU);
#   3) ключ с хаба — защищает только от порчи по пути, НЕ от взлома хаба (предупреждаем).
pin="$conf/release.pub"
[[ -z "$pubkey" || "$pubkey" =~ ^RW[A-Za-z0-9+/]{54}$ ]] || { echo '--pubkey: строка ключа minisign (RW...).' >&2; exit 1; }
if [[ -n "$pubkey" ]]; then printf 'untrusted comment: stackwatch release key\n%s\n' "$pubkey" > "$root/release.pub.new"
elif [[ -f "$pin" ]]; then cp "$pin" "$root/release.pub.new"
elif fetch "$url/install/release.pub" "$root/release.pub.new" 2>/dev/null; then echo 'ВНИМАНИЕ: ключ релизов взят с хаба (TOFU). Надёжнее передать --pubkey из репозитория.' >&2
else rm -f "$root/release.pub.new"; fi
if [[ -f "$root/release.pub.new" ]]; then
  if [[ -n "$agent_file" ]]; then cp "$agent_file.minisig" "$root/agent.new.mjs.minisig"
  else fetch "$url/agent.mjs.minisig" "$root/agent.new.mjs.minisig"; fi
  min_version=$(cat "$conf/release.version" 2>/dev/null || echo 0.0.0)
  # >>> verify-minisig (встроено в установщик: не скачиваем проверяльщик с того же хаба)
  verify_js='
const c=require("crypto"),fs=require("fs");const [pubF,fileF,sigF,minV]=process.argv.slice(1);
const die=m=>{console.error(m);process.exit(1)};
const pl=fs.readFileSync(pubF,"utf8").split(/\r?\n/).find(l=>l&&!l.startsWith("untrusted comment:"));
const pb=Buffer.from(pl||"","base64");if(pb.length!==42||pb.subarray(0,2).toString()!=="Ed")die("Некорректный публичный ключ.");
const key=c.createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),pb.subarray(10)]),format:"der",type:"spki"});
const L=fs.readFileSync(sigF,"utf8").split(/\r?\n/);if(L.length<4||!L[2].startsWith("trusted comment: "))die("Некорректная подпись.");
const sb=Buffer.from(L[1],"base64");if(sb.length!==74||sb.subarray(0,2).toString()!=="ED")die("Некорректная подпись.");
if(!sb.subarray(2,10).equals(pb.subarray(2,10)))die("Подпись сделана другим ключом.");
const sig=sb.subarray(10),data=c.createHash("blake2b512").update(fs.readFileSync(fileF)).digest();
if(!c.verify(null,data,key,sig))die("Подпись agent.mjs неверна.");
const t=L[2].slice(17);if(!c.verify(null,Buffer.concat([sig,Buffer.from(t)]),key,Buffer.from(L[3],"base64")))die("Подпись комментария неверна.");
const f=Object.fromEntries(t.split(/\s+/).map(p=>p.split("=")).filter(p=>p.length===2));
if(f.file!=="agent.mjs"||!/^\d+\.\d+\.\d+$/.test(f.version||""))die("Подпись не для agent.mjs.");
const a=f.version.split(".").map(Number),b=minV.split(".").map(Number);
for(let i=0;i<3;i++){if(a[i]>b[i])break;if(a[i]<b[i])die("Откат на старую версию "+f.version+" (установлена "+minV+") запрещён.")}
const src=fs.readFileSync(fileF,"utf8");if(!src.includes("const VERSION = \x27"+f.version+"\x27"))die("Версия в подписи не совпадает с agent.mjs.");
console.log(f.version);
'
  # <<< verify-minisig
  version=$("$node_bin" -e "$verify_js" "$root/release.pub.new" "$root/agent.new.mjs" "$root/agent.new.mjs.minisig" "$min_version") || { rm -f "$root"/*.new*; echo 'Подпись не прошла проверку, агент НЕ установлен.' >&2; exit 1; }
  echo "Подпись agent.mjs $version верна." >&2
  install -m 600 "$root/release.pub.new" "$pin"; printf '%s' "$version" > "$conf/release.version"
  rm -f "$root/release.pub.new" "$root/agent.new.mjs.minisig"
elif [[ "$allow_unsigned" == 1 ]]; then echo 'ВНИМАНИЕ: агент установлен без проверки подписи (--allow-unsigned).' >&2
else
  # Совместимость: пока ключ релизов не создан, хаб его не раздаёт — ставим с предупреждением.
  echo 'ВНИМАНИЕ: хаб не публикует подпись агента — проверка пропущена. Настройте подпись: docs/signed-agent.md' >&2
fi
"$node_bin" --check "$root/agent.new.mjs"
install -m 644 -o root -g root "$root/agent.new.mjs" "$root/agent.mjs" && rm -f "$root/agent.new.mjs"

# --- Конфигурация и ключ ---
printf '%s' "$key" > "$conf/push.key"; chmod 600 "$conf/push.key"; unset key
cat > "$conf/agent.env" <<ENV
STACKWATCH_URL=$url
MONITOR_ID=$id
PUSH_INTERVAL=$interval
AGENT_SERVICES=$svc
AGENT_AUTO_UPDATE=$auto_update
ENV
chmod 600 "$conf/agent.env"

# --- Runbooks: локальный allowlist + polkit «restart только этих юнитов» для пользователя агента ---
rb_credential=''
if [[ -n "$runbooks" ]]; then
  [[ "$runbooks" =~ ^[a-z0-9][a-z0-9_-]{0,47}=[A-Za-z0-9@._-]{1,128}\.service(,[a-z0-9][a-z0-9_-]{0,47}=[A-Za-z0-9@._-]{1,128}\.service){0,19}$ ]] || { echo '--runbooks: имя=юнит.service через запятую.' >&2; exit 1; }
  json='{' units=''
  IFS=',' read -ra pairs <<< "$runbooks"
  for p in "${pairs[@]}"; do json+="\"${p%%=*}\":{\"restart\":\"${p#*=}\"},"; units+="\"${p#*=}\","; done
  printf '%s}\n' "${json%,}" > "$conf/runbooks.json"; chmod 600 "$conf/runbooks.json"
  install -d -m 755 /etc/polkit-1/rules.d
  cat > /etc/polkit-1/rules.d/50-stackwatch-agent.rules <<RULES
// Managed by StackWatch: агенту разрешён только restart перечисленных юнитов
polkit.addRule(function(action, subject) {
  if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "stackwatch-agent" &&
      action.lookup("verb") == "restart" && [${units%,}].indexOf(action.lookup("unit")) >= 0) return polkit.Result.YES;
});
RULES
  chmod 644 /etc/polkit-1/rules.d/50-stackwatch-agent.rules
  echo 'AGENT_RUNBOOKS=1' >> "$conf/agent.env"
  rb_credential="LoadCredential=runbooks:$conf/runbooks.json"
else
  rm -f "$conf/runbooks.json" /etc/polkit-1/rules.d/50-stackwatch-agent.rules
fi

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
$rb_credential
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

# --- Помощник самообновления (docs/auto-update.md) ---
# Сам агент свой файл менять не может (песочница выше) — и не должен. Раз в сутки короткоживущий
# oneshot от root берёт у хаба подписанный agent.mjs, проверяет закреплённым ключом и запретом отката,
# атомарно подменяет и перезапускает агента; не поднялся — возвращает прежний файл.
# Писать может только в $root и $conf, ключ push не получает, сеть — только исходящая.
# Ставится лишь при подписанной установке (есть закреплённый ключ): без ключа обновлять нечем доверять.
if [[ -f "$pin" ]]; then
cat > /etc/systemd/system/stackwatch-agent-update.service <<UNIT
# Managed by StackWatch push-agent installer
[Unit]
Description=StackWatch agent self-update (signed releases only)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
EnvironmentFile=$conf/agent.env
Environment=AGENT_CONF_DIR=$conf
ExecStart=$node_bin $root/agent.mjs --self-update
TimeoutStartSec=5min
ProtectSystem=strict
ReadWritePaths=$root $conf
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
# CAP_SYS_ADMIN нужен только для systemctl try-restart (проверка прав в systemd); остальные возможности root убраны
CapabilityBoundingSet=CAP_SYS_ADMIN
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
SystemCallErrorNumber=EPERM
MemoryMax=192M
UMask=0022
UNIT
cat > /etc/systemd/system/stackwatch-agent-update.timer <<UNIT
# Managed by StackWatch push-agent installer
[Unit]
Description=StackWatch agent self-update window (after the hub window)
[Timer]
OnCalendar=*-*-* 02:30:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
chmod 644 /etc/systemd/system/stackwatch-agent-update.service /etc/systemd/system/stackwatch-agent-update.timer
fi

systemctl daemon-reload
if [[ "${SW_FIM_HELPER:-1}" != 0 ]]; then systemctl enable --now stackwatch-fim.timer >/dev/null && systemctl start stackwatch-fim.service || echo 'Помощник целостности не запустился: journalctl -u stackwatch-fim -n 20' >&2; fi
systemctl enable --now stackwatch-agent.service >/dev/null
if [[ -f /etc/systemd/system/stackwatch-agent-update.timer ]]; then systemctl enable --now stackwatch-agent-update.timer >/dev/null; fi
systemctl restart stackwatch-agent.service
sleep 5
if systemctl is-active --quiet stackwatch-agent.service; then
  echo 'Агент запущен. Через ~30 с хост появится в панели как «на связи».'
  echo 'Логи: journalctl -u stackwatch-agent -f'
else
  echo 'Агент не запустился: journalctl -u stackwatch-agent -n 30' >&2; exit 1
fi
