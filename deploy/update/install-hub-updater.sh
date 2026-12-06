#!/usr/bin/env bash
# Установка самообновления хаба: systemd-таймер раз в сутки в ночное окно (docs/auto-update.md).
#
#   sudo bash /opt/stackwatch/deploy/update/install-hub-updater.sh            # окно 04:00 по времени сервера
#   sudo bash /opt/stackwatch/deploy/update/install-hub-updater.sh --time 01:00 --now
#
#   --time HH:MM    начало окна обновлений (+ случайная задержка до 20 мин)
#   --now           сразу после установки обновить хаб до последнего подписанного релиза
#   --pubkey RW...  публичный ключ релизов (по умолчанию — из deploy/release/stackwatch-release.pub в /opt/stackwatch)
#   --replace-key   разрешить заменить уже закреплённый ключ (только при плановой смене ключа)
#
# Выключить автообновление: sudo sed -i 's/^AUTO_UPDATE=.*/AUTO_UPDATE=0/' /etc/stackwatch/update.env
# Удалить: sudo systemctl disable --now stackwatch-hub-update.timer
set -euo pipefail
umask 077

at='04:00' now=0 pubkey='' replace=0 dir=/opt/stackwatch
while [[ $# -gt 0 ]]; do
  case "$1" in
    --time) at=$2; shift 2;;
    --now) now=1; shift;;
    --pubkey) pubkey=$2; shift 2;;
    --replace-key) replace=1; shift;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 1;;
  esac
done
[[ $(id -u) == 0 ]] || { echo 'Запустите через sudo.' >&2; exit 1; }
[[ "$at" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || { echo '--time: ЧЧ:ММ, например 04:00' >&2; exit 1; }
[[ -z "$pubkey" || "$pubkey" =~ ^RW[A-Za-z0-9+/]{54}$ ]] || { echo '--pubkey: строка ключа minisign (RW...).' >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'Нужен systemd.' >&2; exit 1; }
for c in docker git curl flock; do command -v "$c" >/dev/null || { echo "Нет $c." >&2; exit 1; }; done
[[ -f "$dir/.env.production" && -d "$dir/.git" ]] || { echo "Хаб не найден в $dir (нужны .git и .env.production)." >&2; exit 1; }
src="$dir/deploy/update"
[[ -f "$src/hub-update.sh" && -f "$src/verify-release.mjs" ]] || { echo "В $dir старая версия без deploy/update — обновите код: git -C $dir pull" >&2; exit 1; }

# --- Ключ: закрепляем один раз; молча заменить его нельзя ---
conf=/etc/stackwatch pin=/etc/stackwatch/release.pub
install -d -m 755 "$conf"
if [[ -n "$pubkey" ]]; then new=$(printf 'untrusted comment: stackwatch release key\n%s\n' "$pubkey")
elif [[ -s "$dir/deploy/release/stackwatch-release.pub" ]]; then new=$(cat "$dir/deploy/release/stackwatch-release.pub")
else echo 'Публичного ключа релизов нет: сначала создайте ключ и закоммитьте его (docs/releases.md) или передайте --pubkey.' >&2; exit 1; fi
key_line() { grep -v '^untrusted comment:' | grep -m1 -E '^RW[A-Za-z0-9+/]{54}$'; }
new_line=$(key_line <<< "$new") || { echo 'Ключ не похож на minisign (RW...).' >&2; exit 1; }
if [[ -s "$pin" ]] && [[ "$(key_line < "$pin")" != "$new_line" ]]; then
  [[ $replace == 1 ]] || { echo "Уже закреплён ДРУГОЙ ключ ($pin). Если это плановая смена ключа — повторите с --replace-key." >&2; exit 1; }
  echo 'ВНИМАНИЕ: закреплённый ключ заменён.' >&2
fi
printf 'untrusted comment: stackwatch release key (pinned)\n%s\n' "$new_line" > "$pin"; chmod 644 "$pin"
echo "Ключ релизов закреплён: $new_line"

# --- Режим compose: за host nginx (приложение на 127.0.0.1:4310) или со своим Caddy ---
files=compose.production.yaml
if [[ -f /etc/nginx/conf.d/stackwatch.conf ]] || ss -Htln '( sport = :4310 )' 2>/dev/null | grep -q '127.0.0.1:4310'; then
  files=compose.production.yaml:compose.nginx.yaml; echo 'Режим: за существующим nginx (его не трогаем).'
fi

if [[ ! -f "$conf/update.env" ]]; then
  cat > "$conf/update.env" <<ENV
# Самообновление хаба StackWatch (docs/auto-update.md)
# AUTO_UPDATE=0 — выключить ночное обновление (ручное stackwatch-hub-update --now работает всегда)
AUTO_UPDATE=1
REPO=Georgiy-DevOps/StackWatch
DIR=$dir
COMPOSE_FILES=$files
KEEP_BACKUPS=3
ENV
else
  sed -i "s#^COMPOSE_FILES=.*#COMPOSE_FILES=$files#" "$conf/update.env"
fi
chmod 644 "$conf/update.env"

install -d -m 755 /usr/local/lib/stackwatch-update
install -m 644 "$src/verify-release.mjs" /usr/local/lib/stackwatch-update/verify-release.mjs
install -m 755 "$src/hub-update.sh" /usr/local/sbin/stackwatch-hub-update
install -d -m 700 /var/lib/stackwatch-update /var/backups/stackwatch

cat > /etc/systemd/system/stackwatch-hub-update.service <<'UNIT'
# Managed by StackWatch deploy/update/install-hub-updater.sh
[Unit]
Description=StackWatch hub auto-update (signed releases only)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/stackwatch-hub-update --timer
TimeoutStartSec=45min
Environment=HOME=/var/lib/stackwatch-update
# Доступ к docker = root, поэтому песочница ограничена: /usr, /boot, /etc только чтение, без /home
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictSUIDSGID=yes
LockPersonality=yes
Nice=10
IOSchedulingClass=idle
UNIT
cat > /etc/systemd/system/stackwatch-hub-update.timer <<UNIT
# Managed by StackWatch deploy/update/install-hub-updater.sh
[Unit]
Description=StackWatch hub auto-update window
[Timer]
OnCalendar=*-*-* $at:00
RandomizedDelaySec=20min
Persistent=false
[Install]
WantedBy=timers.target
UNIT
chmod 644 /etc/systemd/system/stackwatch-hub-update.service /etc/systemd/system/stackwatch-hub-update.timer
systemctl daemon-reload
systemctl enable --now stackwatch-hub-update.timer >/dev/null

echo "Окно обновлений: ежедневно с $at (время сервера: $(date +%Z), сейчас $(date +%H:%M))."
systemctl list-timers stackwatch-hub-update.timer --no-pager | head -2
if [[ $now == 1 ]]; then /usr/local/sbin/stackwatch-hub-update --now; else /usr/local/sbin/stackwatch-hub-update --check || true; fi
echo 'Журнал обновлений: journalctl -u stackwatch-hub-update -n 50'
