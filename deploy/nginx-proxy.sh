#!/usr/bin/env bash
# Подключение StackWatch к уже работающему на хосте nginx (вместо Caddy) + сертификат Let's Encrypt через certbot.
#   sudo bash deploy/nginx-proxy.sh --domain 84-21-173-88.sslip.io [--email admin@example.com]
#
# Чужие сайты nginx не трогаем: добавляем отдельный файл server-блока и перед каждым reload проверяем nginx -t.
# Приложение опубликовано только на 127.0.0.1:4310, поэтому X-Forwarded-For от nginx доверенный (TRUST_PROXY=1).
set -euo pipefail
umask 022
domain='' email=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) domain=$2; shift 2;;
    --email) email=$2; shift 2;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 1;;
  esac
done
[[ $(id -u) == 0 ]] || { echo 'Запустите через sudo.' >&2; exit 1; }
[[ "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo '--domain: домен без протокола.' >&2; exit 1; }
[[ -z "$email" || "$email" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]] || { echo '--email: адрес для уведомлений Let'"'"'s Encrypt.' >&2; exit 1; }
command -v nginx >/dev/null || { echo 'nginx не найден.' >&2; exit 1; }
command -v certbot >/dev/null || apt-get install -y -qq certbot
dir=/opt/stackwatch
cd "$dir"

echo '== 1/4 Перезапуск StackWatch без Caddy, только на 127.0.0.1:4310'
# Убираем контейнер Caddy от прошлой попытки (он не смог занять 80/443)
docker compose --env-file .env.production -f compose.production.yaml rm -sf gateway >/dev/null 2>&1 || true
docker compose --env-file .env.production -f compose.production.yaml -f compose.nginx.yaml up -d --remove-orphans
# Первые попытки могут упасть, пока контейнер стартует: ошибки повторов не печатаем
for _ in $(seq 1 30); do curl -fs -o /dev/null -H "Host: $domain" http://127.0.0.1:4310/ && break; sleep 2; done
curl -fsS -o /dev/null -H "Host: $domain" http://127.0.0.1:4310/ || { echo 'Приложение не отвечает на 127.0.0.1:4310' >&2; exit 1; }

conf=/etc/nginx/conf.d/stackwatch.conf
webroot=/var/www/stackwatch-acme
install -d -m 755 "$webroot"

echo '== 2/4 HTTP-блок для проверки ACME'
cat > "$conf" <<NGINX
# Managed by StackWatch deploy/nginx-proxy.sh
server {
    listen 80;
    server_name $domain;
    location ^~ /.well-known/acme-challenge/ { root $webroot; }
    location / { return 301 https://\$host\$request_uri; }
}
NGINX
nginx -t && systemctl reload nginx

echo '== 3/4 Сертификат Let'"'"'s Encrypt'
if [[ ! -f /etc/letsencrypt/live/$domain/fullchain.pem ]]; then
  if [[ -n "$email" ]]; then reg=(--email "$email"); else reg=(--register-unsafely-without-email); fi
  certbot certonly --webroot -w "$webroot" -d "$domain" --non-interactive --agree-tos "${reg[@]}"
fi
# Автопродление: certbot.timer уже есть в пакете; после продления nginx перечитывает сертификат
install -d -m 755 /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\nsystemctl reload nginx\n' > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh

echo '== 4/4 HTTPS-блок'
cat >> "$conf" <<NGINX
server {
    listen 443 ssl;
    http2 on;
    server_name $domain;
    ssl_certificate     /etc/letsencrypt/live/$domain/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$domain/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:stackwatch_ssl:10m;
    add_header Strict-Transport-Security "max-age=31536000" always;
    client_max_body_size 64k;   # агентам хватает 32 КБ; больше — отрезаем на входе
    location / {
        proxy_pass http://127.0.0.1:4310;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;            # приложение сверяет Host с PUBLIC_ORIGIN
        proxy_set_header X-Forwarded-For \$remote_addr;  # перезаписываем, а не дописываем: клиент не подделает IP
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 30s;
    }
}
NGINX
nginx -t && systemctl reload nginx

# reload nginx асинхронный: первая попытка может попасть на старую конфигурацию
for _ in $(seq 1 10); do curl -fs -o /dev/null "https://$domain/" && { echo "Готово: https://$domain"; echo "Ключ входа: sudo grep ACCESS_KEY $dir/.env.production"; exit 0; }; sleep 3; done
echo "https://$domain не отвечает. Проверьте: nginx -t; journalctl -u nginx -n 30; docker compose -f $dir/compose.production.yaml ps" >&2
exit 1
