#!/bin/sh
# Подписывает CSR агента ключом CA. CN должен быть UUID проверки — хаб примет сертификат
# только для неё. Выводит отпечаток: закрепите его в панели (PUT /api/monitors/<id>/mtls).
#   sh deploy/mtls/sign-agent.sh <каталог-CA> <agent.csr> <MONITOR_ID> [дней=365]
set -eu
dir=${1:?каталог CA}; csr=${2:?CSR агента}; id=${3:?UUID проверки}; days=${4:-365}
echo "$id" | grep -Eq '^[a-f0-9-]{36}$' || { echo "MONITOR_ID должен быть UUID" >&2; exit 1; }
# Не доверяем содержимому CSR: CN проверяем явно и задаём расширения сами
cn=$(openssl req -in "$csr" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')
[ "$cn" = "$id" ] || { echo "CN в CSR ($cn) не совпадает с $id" >&2; exit 1; }
openssl req -in "$csr" -noout -verify >/dev/null
ext=$(mktemp); trap 'rm -f "$ext"' EXIT
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$ext"
out="agent-$id.crt"
openssl x509 -req -in "$csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days "$days" -sha256 -extfile "$ext" -subj "/CN=$id" -out "$out"
echo "Сертификат: $out (скопируйте на хост в /etc/stackwatch/agent.crt)"
openssl x509 -in "$out" -noout -fingerprint -sha256
