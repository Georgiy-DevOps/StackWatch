#!/usr/bin/env bash
# Развёртывание сервера StackWatch (хаба) на чистом Ubuntu 24.04 одной командой.
#
#   sudo bash deploy/deploy-hub.sh [--domain monitor.example.com] [--ref main] [--ssh-port 22]
#
# Без --domain используется <ip-через-дефисы>.sslip.io: Let's Encrypt выпускает на него сертификат,
# DNS настраивать не нужно. Для постоянной установки лучше свой поддомен.
#
# Что делает (идемпотентно, повторный запуск безопасен):
#  1. ставит Docker из официального репозитория (ключ apt проверяется по отпечатку);
#  2. включает ufw: наружу только SSH (с rate limit), 80 и 443;
#  3. включает автоматические security-обновления;
#  4. клонирует/обновляет StackWatch в /opt/stackwatch на указанный ref;
#  5. генерирует .env.production со случайными ключами (если его ещё нет) и запускает compose.
# Запускайте с открытой второй SSH-сессией: ошибка в firewall не должна оставить вас снаружи.
set -euo pipefail
umask 077

domain='' domain_given=0 ref='main' ssh_port=22 repo='https://github.com/Georgiy-DevOps/StackWatch.git'
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) domain=$2; domain_given=1; shift 2;;
    --ref) ref=$2; shift 2;;
    --ssh-port) ssh_port=$2; shift 2;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 1;;
  esac
done
[[ $(id -u) == 0 ]] || { echo 'Запустите через sudo.' >&2; exit 1; }
. /etc/os-release
[[ "$ID" == ubuntu ]] || echo "ВНИМАНИЕ: скрипт проверен на Ubuntu 24.04, у вас $PRETTY_NAME" >&2
[[ "$ref" =~ ^[A-Za-z0-9._/-]{1,100}$ ]] || { echo '--ref: имя ветки или тега.' >&2; exit 1; }
[[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] || { echo '--ssh-port: число.' >&2; exit 1; }

if [[ -z "$domain" ]]; then
  ip=$(curl -4fsS --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Не удалось определить публичный IPv4, задайте --domain.' >&2; exit 1; }
  domain="${ip//./-}.sslip.io"
fi
[[ "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo '--domain: домен без протокола и пути.' >&2; exit 1; }
echo "== Домен панели: $domain"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl git gnupg ufw unattended-upgrades >/dev/null

# --- 1. Docker ---
if ! command -v docker >/dev/null; then
  echo '== Установка Docker'
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL --proto '=https' https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  # Отпечаток официального ключа Docker: подмена ключа на зеркале не пройдёт
  fp=$(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | awk -F: '/^fpr/ {print $10; exit}')
  [[ "$fp" == 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 ]] || { echo "Неожиданный отпечаток ключа Docker: $fp" >&2; exit 1; }
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
fi
systemctl enable --now docker >/dev/null

# --- 2. Firewall ---
# Помните: опубликованные Docker-порты обходят ufw. Поэтому в compose наружу публикуются только 80/443 (Caddy),
# а приложение слушает внутри сети Docker. ufw — второй слой для всего остального.
echo '== Firewall'
if ufw status | grep -q '^Status: active'; then
  # На общем хосте ufw уже настроен под другие проекты: только добавляем свои правила, политику не трогаем
  ufw allow 80/tcp comment 'http' >/dev/null
  ufw allow 443/tcp comment 'https' >/dev/null
else
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw limit "$ssh_port/tcp" comment 'ssh' >/dev/null
  ufw allow 80/tcp comment 'acme + redirect' >/dev/null
  ufw allow 443/tcp comment 'https' >/dev/null
  ufw --force enable >/dev/null
fi

# --- 3. Security-обновления ---
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 || true

# --- 4. Код ---
dir=/opt/stackwatch
if [[ -d "$dir/.git" ]]; then
  git -C "$dir" fetch -q --depth 1 origin "$ref"
  git -C "$dir" checkout -q --force FETCH_HEAD
else
  git clone -q --depth 1 --branch "$ref" "$repo" "$dir"
fi
echo "== Версия: $(git -C "$dir" rev-parse --short HEAD) ($ref)"

# --- 5. Конфигурация и запуск ---
env_file="$dir/.env.production"
if [[ ! -f "$env_file" ]]; then
  printf 'DOMAIN=%s\nACCESS_KEY=%s\nHEALTH_TOKEN=%s\nRETENTION_DAYS=30\nBACKUP_HOURS=24\nBACKUP_KEEP=7\n' \
    "$domain" "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > "$env_file"
  chmod 600 "$env_file"
  echo "== Создан $env_file (ключ входа ACCESS_KEY — внутри, в лог не выводится)"
else
  # Смена домена (например, с sslip.io на свой) — одна переменная. Ключи при этом сохраняются.
  # Агентам после смены нужно обновить STACKWATCH_URL (/etc/stackwatch-agent/agent.env или run-agent.cmd).
  if ! grep -q "^DOMAIN=$domain$" "$env_file"; then
    if [[ $domain_given == 1 ]]; then sed -i "s/^DOMAIN=.*/DOMAIN=$domain/" "$env_file"; echo "== DOMAIN изменён на $domain"
    else domain=$(sed -n 's/^DOMAIN=//p' "$env_file"); echo "== Оставляю DOMAIN=$domain из $env_file"; fi
  fi
fi
cd "$dir"
# 80/443 уже занимает другой веб-сервер (не наш Caddy)? Тогда встаём за него, а не воюем за порты.
if ss -Htlnp '( sport = :80 or sport = :443 )' | grep -q nginx; then
  echo '== Порты 80/443 заняты nginx — режим «за существующим nginx»'
  docker compose --env-file .env.production -f compose.production.yaml -f compose.nginx.yaml build
  exec bash "$dir/deploy/nginx-proxy.sh" --domain "$domain"
fi
docker compose --env-file .env.production -f compose.production.yaml up -d --build --remove-orphans

echo '== Ожидание TLS-сертификата и готовности'
for _ in $(seq 1 30); do
  if curl -fsS --max-time 5 "https://$domain/" -o /dev/null; then
    echo "Готово: https://$domain"
    echo "Ключ входа: sudo grep ACCESS_KEY $env_file"
    echo 'Дальше: «Добавить сервер» → «Push-агент» → выполните команду установки на этом же хосте, чтобы хаб мониторил и сам себя.'
    exit 0
  fi
  sleep 5
done
echo "Панель не ответила по https://$domain за 150 с. Логи: docker compose -f $dir/compose.production.yaml logs --tail 50" >&2
exit 1
