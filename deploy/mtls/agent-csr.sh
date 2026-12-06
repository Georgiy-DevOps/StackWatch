#!/bin/sh
# Запускать НА ХОСТЕ агента: закрытый ключ создаётся здесь и никуда не передаётся.
# На хаб уходит только CSR (публичная часть).
#   sh deploy/mtls/agent-csr.sh <MONITOR_ID> [/etc/stackwatch]
set -eu
id=${1:?UUID проверки из панели}; dir=${2:-/etc/stackwatch}
echo "$id" | grep -Eq '^[a-f0-9-]{36}$' || { echo "MONITOR_ID должен быть UUID" >&2; exit 1; }
umask 077
mkdir -p "$dir"
openssl ecparam -name prime256v1 -genkey -noout -out "$dir/agent.key"
openssl req -new -key "$dir/agent.key" -subj "/CN=$id" -out "$dir/agent.csr"
echo "Ключ: $dir/agent.key (не копируйте его никуда). Передайте на хаб $dir/agent.csr:"
cat "$dir/agent.csr"
