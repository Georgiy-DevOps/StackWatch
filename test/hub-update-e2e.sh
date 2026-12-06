#!/usr/bin/env bash
# Сквозной тест самообновления хаба на настоящем Docker (не входит в node --test, нужен docker и root):
#   sudo bash test/hub-update-e2e.sh
# Сценарии: 1) обновление на подписанный релиз с сохранением данных; 2) сломанный релиз -> откат
# данных, образа и кода; 3) подмена коммита в манифесте и откат версии -> отказ.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
w=$(mktemp -d /tmp/sw-hub-e2e.XXXXXX); chmod 755 "$w"
proj=swe2e$RANDOM
cleanup() { docker compose -p "$proj" --project-directory "$w/hub" --env-file "$w/hub/.env.production" -f "$w/hub/compose.production.yaml" -f "$w/hub/compose.nginx.yaml" down -v >/dev/null 2>&1 || true; rm -rf "$w"; }
trap cleanup EXIT
ok() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }

# --- «GitHub»: bare-репозиторий и каталог релизов (file://, разрешено только флагом теста) ---
git -C "$repo" archive --format=tar HEAD | (mkdir -p "$w/src" && tar -x -C "$w/src")
git -C "$w/src" init -q -b main && git -C "$w/src" -c user.name=t -c user.email=t@t add -A && git -C "$w/src" -c user.name=t -c user.email=t@t commit -qm A
# Порт приложения меняем, чтобы не конфликтовать с чем-то на машине
sed -i 's/127.0.0.1:4310:4310/127.0.0.1:14310:4310/' "$w/src/compose.nginx.yaml"; git -C "$w/src" -c user.name=t -c user.email=t@t commit -qam port
git clone -q --bare "$w/src" "$w/origin.git"
git clone -q "file://$w/origin.git" "$w/hub"
printf 'DOMAIN=hub.test\nACCESS_KEY=e2e-access-key-000000000000\nHEALTH_TOKEN=e2e-health-token-00000000000000000000\n' > "$w/hub/.env.production"
node "$repo/deploy/release/keygen.mjs" "$w/keys" >/dev/null
mkdir -p "$w/lib" "$w/etc"; cp "$repo/deploy/update/verify-release.mjs" "$w/lib/"; cp "$w/keys/stackwatch-release.pub" "$w/etc/release.pub"; chmod -R a+rX "$w/lib" "$w/etc"
cat > "$w/etc/update.env" <<ENV
DIR=$w/hub
COMPOSE_FILES=compose.production.yaml:compose.nginx.yaml
RELEASE_BASE=file://$w/rel
PUB=$w/etc/release.pub
STATE=$w/state
BACKUPS=$w/backups
LIB=$w/lib
ENV
export COMPOSE_PROJECT_NAME=$proj SW_UPDATE_CONF=$w/etc/update.env SW_UPDATE_ALLOW_FILE=1
dc() { docker compose --project-directory "$w/hub" --env-file "$w/hub/.env.production" -f "$w/hub/compose.production.yaml" -f "$w/hub/compose.nginx.yaml" "$@"; }

release() { # release <версия> <изменение server.mjs (sed) | ''> [подменить commit]
  local v=$1 change=$2
  [[ -n "$change" ]] && sed -i "$change" "$w/src/server.mjs"
  echo "// release $v" >> "$w/src/healthcheck.mjs"
  git -C "$w/src" -c user.name=t -c user.email=t@t commit -qam "r$v" && git -C "$w/src" tag "v$v"
  git -C "$w/src" push -q "$w/origin.git" main "v$v"
  local c; c=$(git -C "$w/src" rev-parse HEAD)
  (cd "$w/src" && node deploy/release/release.mjs manifest "$v" "${3:-$c}" "$w/dist-$v" >/dev/null && node deploy/release/release.mjs sign "$w/keys/stackwatch-release.key" "$w/dist-$v" >/dev/null)
  mkdir -p "$w/rel/latest/download" "$w/rel/download/v$v"
  cp "$w/dist-$v"/* "$w/rel/download/v$v/"; cp "$w/dist-$v"/release.json* "$w/rel/latest/download/"
}

echo '== Запуск исходной версии'
dc up -d --build >/dev/null 2>&1
for _ in $(seq 1 30); do curl -fsS -H 'Host: hub.test' http://127.0.0.1:14310/api/session >/dev/null 2>&1 && break; sleep 2; done
# Маркер в томе данных: после обновления он должен остаться, после сломанного релиза — вернуться из бэкапа
docker exec "$(dc ps -q pulsewatch)" sh -c 'echo 1 > /app/data/e2e-marker'
marker() { docker exec "$(dc ps -q pulsewatch)" cat /app/data/e2e-marker 2>/dev/null; }
[[ "$(marker)" == 1 ]] && ok 'исходная версия с данными' || fail 'нет маркера в базе'

echo '== 1. Подписанный релиз 9.0.0'
release 9.0.0 ''
bash "$repo/deploy/update/hub-update.sh" --now
[[ "$(git -C "$w/hub" rev-parse HEAD)" == "$(git -C "$w/src" rev-parse v9.0.0)" ]] && ok 'код на коммите релиза' || fail 'не тот коммит'
[[ "$(cat "$w/state/version")" == 9.0.0 ]] && ok 'state/version = 9.0.0' || fail 'state'
[[ "$(marker)" == 1 ]] && ok 'данные сохранены' || fail 'данные потеряны'
curl -fsS -H 'Host: hub.test' http://127.0.0.1:14310/agent.mjs.minisig | grep -q 'file=agent.mjs' && ok 'хаб раздаёт подпись агента' || fail 'нет /agent.mjs.minisig'
ls "$w/backups"/pre-v9.0.0-*.tar.gz >/dev/null && ok 'бэкап сделан' || fail 'нет бэкапа'
bash "$repo/deploy/update/hub-update.sh" --now | grep -q 'последняя версия' && ok 'повторный запуск: обновлять нечего' || fail 'повтор'

echo '== 2. Сломанный релиз 9.1.0 -> откат'
# Сломанная версия успевает испортить данные и падает: откат обязан вернуть их из бэкапа
release 9.1.0 "1i import { writeFileSync as __w } from 'node:fs'; __w('/app/data/e2e-marker', 'broken'); throw new Error('broken release');"
# После «плохого» запуска данные должны вернуться к состоянию до обновления
if bash "$repo/deploy/update/hub-update.sh" --now; then fail 'сломанный релиз прошёл'; fi
[[ "$(git -C "$w/hub" rev-parse HEAD)" == "$(git -C "$w/src" rev-parse v9.0.0)" ]] && ok 'код вернулся на 9.0.0' || fail 'код не откатился'
[[ "$(cat "$w/state/bad_version")" == 9.1.0 ]] && ok '9.1.0 помечен неудачным' || fail 'bad_version'
[[ "$(marker)" == 1 ]] && ok 'хаб жив, данные на месте' || fail 'после отката нет данных'
bash "$repo/deploy/update/hub-update.sh" --timer | grep -q 'откатывался' && ok 'ночной запуск не повторяет неудачный релиз' || fail 'повтор неудачного'
sed -i '1d' "$w/src/server.mjs"; git -C "$w/src" -c user.name=t -c user.email=t@t commit -qam unbreak

echo '== 3. Подмена коммита и откат версии'
release 9.2.0 '' "$(git -C "$w/src" rev-parse v9.0.0)"
out=$(bash "$repo/deploy/update/hub-update.sh" --now 2>&1 || true)
if grep -q 'НЕ обновляю' <<< "$out"; then ok 'тег не совпал с подписанным коммитом -> отказ'; else fail 'подмена коммита прошла'; fi
cp "$w/dist-9.0.0"/release.json* "$w/rel/latest/download/"
bash "$repo/deploy/update/hub-update.sh" --now | grep -q 'последняя версия' && ok 'повтор старого подписанного релиза — ничего не делает' || fail 'replay'
echo 'tampered' >> "$w/rel/latest/download/release.json"
if bash "$repo/deploy/update/hub-update.sh" --now 2>/dev/null; then fail 'испорченный манифест прошёл'; else ok 'испорченный манифест отклонён'; fi
echo 'ВСЕ СЦЕНАРИИ ПРОШЛИ'
