#!/bin/sh
# Создаёт собственный CA хаба и серверный сертификат для mTLS-порта.
# Запускать на хабе. Ключ CA — самое ценное: держите его вне сервера (офлайн/в сейфе),
# на хабе нужны только ca.crt, server.crt и server.key.
#   sh deploy/mtls/ca.sh <каталог> <dns-имя-хаба>
set -eu
dir=${1:?каталог для CA}; name=${2:?DNS-имя хаба, например hub.example.com}
case "$name" in *[!A-Za-z0-9.-]*) echo "Недопустимое имя: $name" >&2; exit 1;; esac
umask 077
mkdir -p "$dir"
if [ ! -f "$dir/ca.key" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$dir/ca.key"
  openssl req -x509 -new -key "$dir/ca.key" -sha256 -days 3650 -subj "/CN=StackWatch agent CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$dir/ca.crt"
fi
openssl ecparam -name prime256v1 -genkey -noout -out "$dir/server.key"
openssl req -new -key "$dir/server.key" -subj "/CN=$name" -out "$dir/server.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$name" > "$dir/server.ext"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 825 -sha256 -extfile "$dir/server.ext" -out "$dir/server.crt"
rm -f "$dir/server.csr" "$dir/server.ext"
chmod 600 "$dir"/*.key
echo "Готово. MTLS_CA=$dir/ca.crt MTLS_CERT=$dir/server.crt MTLS_KEY=$dir/server.key"
echo "Перенесите $dir/ca.key с сервера после выпуска сертификатов агентов."
