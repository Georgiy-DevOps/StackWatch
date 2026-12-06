#!/usr/bin/env bash
# Самообновление хаба StackWatch: только подписанные релизы (docs/auto-update.md).
# Ставится установщиком deploy/update/install-hub-updater.sh в /usr/local/sbin/stackwatch-hub-update.
#
#   stackwatch-hub-update --check    # что вышло и что стоит, ничего не меняет
#   stackwatch-hub-update --now      # обновить сейчас (работает и при AUTO_UPDATE=0)
#   stackwatch-hub-update --timer    # запуск из systemd-таймера: уважает AUTO_UPDATE=0
#
# Порядок (как патч сервера игры с откатом):
#  1. скачать release.json + подпись последнего релиза, проверить закреплённым ключом
#     (/etc/stackwatch/release.pub) в контейнере без сети; версия строго новее установленной;
#  2. взять тег из git и сверить, что он указывает ровно на коммит из подписанного манифеста;
#  3. собрать новый образ, пока старый работает (сборка упала — хаб не трогаем);
#  4. остановить приложение, сделать бэкап тома с данными, запустить новую версию;
#  5. проверить /healthz (движок жив и тикает); нет — вернуть данные из бэкапа, старый образ и коммит.
# host nginx не трогаем: за ним стоит не только StackWatch.
set -euo pipefail
umask 077
export LC_ALL=C GIT_TERMINAL_PROMPT=0

mode=${1:---check}
case "$mode" in --check|--now|--timer) ;; *) echo 'Использование: stackwatch-hub-update --check | --now | --timer' >&2; exit 2;; esac
[[ $(id -u) == 0 ]] || { echo 'Запустите через sudo.' >&2; exit 1; }

# --- Настройки: /etc/stackwatch/update.env, разбираем строго, файл не исполняем (source) ---
CONF=${SW_UPDATE_CONF:-/etc/stackwatch/update.env}
AUTO_UPDATE=1 REPO=Georgiy-DevOps/StackWatch DIR=/opt/stackwatch COMPOSE_FILES=compose.production.yaml KEEP_BACKUPS=3
RELEASE_BASE='' PUB=/etc/stackwatch/release.pub STATE=/var/lib/stackwatch-update BACKUPS=/var/backups/stackwatch LIB=/usr/local/lib/stackwatch-update
if [[ -f "$CONF" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    if [[ "$line" =~ ^(AUTO_UPDATE|REPO|DIR|COMPOSE_FILES|KEEP_BACKUPS|RELEASE_BASE|PUB|STATE|BACKUPS|LIB)=([A-Za-z0-9._/:@-]*)$ ]]; then
      printf -v "${BASH_REMATCH[1]}" '%s' "${BASH_REMATCH[2]}"
    else echo "Пропускаю строку в $CONF: $line" >&2; fi
  done < "$CONF"
fi
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo 'REPO: owner/name.' >&2; exit 1; }
[[ "$KEEP_BACKUPS" =~ ^[1-9][0-9]?$ ]] || KEEP_BACKUPS=3
RELEASE_BASE=${RELEASE_BASE:-https://github.com/$REPO/releases}
# Только HTTPS. file:// — исключительно для теста (SW_UPDATE_ALLOW_FILE=1 из окружения, не из конфига)
protos='=https'; [[ "${SW_UPDATE_ALLOW_FILE:-0}" == 1 ]] && protos='=https,file'
[[ "$RELEASE_BASE" =~ ^https:// || ( "$protos" == *file && "$RELEASE_BASE" =~ ^file:// ) ]] || { echo 'RELEASE_BASE: только https://' >&2; exit 1; }

log() { echo "[stackwatch-update] $*"; }
die() { log "ОШИБКА: $*" >&2; exit 1; }

if [[ "$mode" == --timer && "$AUTO_UPDATE" != 1 ]]; then log "AUTO_UPDATE=$AUTO_UPDATE в $CONF — автообновление выключено."; exit 0; fi
[[ -s "$PUB" ]] || die "нет закреплённого ключа $PUB (переустановите: deploy/update/install-hub-updater.sh)"
[[ -f "$DIR/.env.production" ]] || die "нет $DIR/.env.production"
command -v docker >/dev/null && command -v git >/dev/null && command -v curl >/dev/null || die 'нужны docker, git, curl'

install -d -m 700 "$STATE" && install -d -m 700 "$BACKUPS"
exec 9>"$STATE/lock"
flock -n 9 || die 'обновление уже идёт'

# Временный каталог в /var/lib, а не в /tmp: его монтирует docker daemon, а у юнита PrivateTmp
tmp=$(mktemp -d "$STATE/run.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
chmod 755 "$tmp"

IFS=':' read -ra cf <<< "$COMPOSE_FILES"
files=(); for f in "${cf[@]}"; do [[ "$f" =~ ^[A-Za-z0-9._-]+\.ya?ml$ && -f "$DIR/$f" ]] || die "COMPOSE_FILES: нет $DIR/$f"; files+=(-f "$DIR/$f"); done
dc() { docker compose --project-directory "$DIR" --env-file "$DIR/.env.production" "${files[@]}" "$@"; }

fetch() { curl --fail --silent --show-error --location --proto "$protos" --proto-redir "$protos" --tlsv1.2 --connect-timeout 15 --max-time 120 --max-filesize 5000000 "$1" -o "$2"; }

cid=$(dc ps -q pulsewatch)
[[ -n "$cid" ]] || die 'контейнер pulsewatch не запущен — сначала разверните хаб (deploy/deploy-hub.sh)'
img_id=$(docker inspect -f '{{.Image}}' "$cid")
img_name=$(docker inspect -f '{{.Config.Image}}' "$cid")
vol=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Name}}{{end}}{{end}}' "$cid")
[[ -n "$vol" ]] || die 'не найден том /app/data'

# Проверка подписи: node из уже работающего (доверенного) образа, без сети, только чтение, nobody
verify() {
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 128m \
    --user 65534:65534 -v "$LIB:/v:ro" -v "$tmp:/r:ro" -v "$PUB:/k/release.pub:ro" -v "$DIR:/d:ro" --entrypoint node "$img_id" /v/verify-release.mjs "$@"
}

current=$(cat "$STATE/version" 2>/dev/null || echo 0.0.0)
max=$(cat "$STATE/max_version" 2>/dev/null || echo "$current")
fetch "$RELEASE_BASE/latest/download/release.json" "$tmp/release.json" || die 'не удалось скачать release.json (релизов ещё нет?)'
fetch "$RELEASE_BASE/latest/download/release.json.minisig" "$tmp/release.json.minisig" || die 'не удалось скачать подпись release.json'
chmod 644 "$tmp"/*
set +e; out=$(verify release /k/release.pub /r/release.json /r/release.json.minisig "$max"); rc=$?; set -e
case $rc in
  0) ;;
  10) log "Установлена последняя версия $current."; exit 0;;
  11) die "последний релиз $out старше установленного максимума $max — похоже на откат, пропускаю";;
  *) die 'подпись релиза не прошла проверку — ничего не меняю';;
esac
read -r version commit agent_version _ <<< "$out"
log "Установлено: $current. Доступен подписанный релиз $version (коммит ${commit:0:12}, агент $agent_version)."
if [[ "$(cat "$STATE/bad_version" 2>/dev/null)" == "$version" && "$mode" != --now ]]; then
  log "$version уже откатывался после неудачного запуска — жду следующего релиза (принудительно: --now)."; exit 0
fi
[[ "$mode" == --check ]] && exit 0

# --- 2. Код: тег должен указывать ровно на подписанный коммит ---
[[ -z "$(git -C "$DIR" status --porcelain --untracked-files=no)" ]] || die "в $DIR есть локальные правки отслеживаемых файлов — разберитесь вручную"
prev_commit=$(git -C "$DIR" rev-parse HEAD)
git -C "$DIR" fetch -q --depth 1 origin "+refs/tags/v$version:refs/tags/v$version" || die "не удалось получить тег v$version"
tag_commit=$(git -C "$DIR" rev-parse "refs/tags/v$version^{commit}")
[[ "$tag_commit" == "$commit" ]] || die "тег v$version указывает на $tag_commit, а подписан $commit — НЕ обновляю"

sig_target="$DIR/deploy/release/agent.mjs.minisig"
[[ -f "$sig_target" ]] && cp -p "$sig_target" "$tmp/agent.mjs.minisig.prev"
restore_code() {
  git -C "$DIR" checkout -q --detach "$prev_commit"
  if [[ -f "$tmp/agent.mjs.minisig.prev" ]]; then cp -p "$tmp/agent.mjs.minisig.prev" "$sig_target"; else rm -f "$sig_target"; fi
}
git -C "$DIR" checkout -q --detach "$commit"

# Подпись агента из релиза кладём рядом с кодом: хаб раздаёт её хостам (/agent.mjs.minisig)
fetch "$RELEASE_BASE/download/v$version/agent.mjs.minisig" "$tmp/agent.mjs.minisig" || { restore_code; die 'не удалось скачать подпись агента'; }
chmod 644 "$tmp/agent.mjs.minisig"
got=$(verify agent /k/release.pub /d/agent.mjs /r/agent.mjs.minisig) || { restore_code; die 'подпись agent.mjs из релиза не сходится с кодом — НЕ обновляю'; }
[[ "$got" == "$agent_version" ]] || { restore_code; die "версия агента $got не совпадает с манифестом $agent_version"; }
install -m 644 "$tmp/agent.mjs.minisig" "$sig_target"

# --- 3. Сборка, пока старая версия работает ---
log "Сборка образа $version…"
old_rb=$(docker image inspect -f '{{.Id}}' stackwatch-rollback:prev 2>/dev/null || true)
docker tag "$img_id" stackwatch-rollback:prev
[[ -n "$old_rb" && "$old_rb" != "$img_id" ]] && docker image rm "$old_rb" >/dev/null 2>&1 || true
if ! dc build -q pulsewatch; then restore_code; die 'сборка не удалась — хаб работает на прежней версии'; fi

# --- 4. Бэкап тома данных при остановленном приложении (консистентная копия SQLite) ---
backup="pre-v$version-$(date -u +%Y%m%d-%H%M%S).tar.gz"
log "Остановка и бэкап данных в $BACKUPS/$backup…"
dc stop -t 30 pulsewatch >/dev/null
if ! docker run --rm --network none --user 0:0 -v "$vol:/data:ro" -v "$BACKUPS:/b" --entrypoint tar stackwatch-rollback:prev czf "/b/$backup" -C /data .; then
  rm -f "$BACKUPS/$backup"; docker tag stackwatch-rollback:prev "$img_name"; restore_code; dc up -d --no-build pulsewatch >/dev/null
  die 'бэкап не удался — вернул прежнюю версию'
fi
chmod 600 "$BACKUPS/$backup"
ls -1t "$BACKUPS"/pre-v*.tar.gz 2>/dev/null | tail -n +"$((KEEP_BACKUPS + 1))" | xargs -r rm -f

# Жив ли хаб: контейнер работает без рестартов, /healthz отвечает, движок тикал за последние 20 с.
# Ответ 503 из-за «просроченных» хостов (агент выключен) — не повод для отката, поэтому смотрим last_tick.
probe_js='const f=require("fs"),h=require("http");const t=process.env.HEALTH_TOKEN||f.readFileSync((process.env.DATA_DIR||"./data")+"/health.key","utf8").trim();
const host=new URL(process.env.PUBLIC_ORIGIN||"http://127.0.0.1").host;
const q=h.get({host:"127.0.0.1",port:process.env.PORT||4310,path:"/healthz",headers:{Host:host,Authorization:"Bearer "+t},timeout:5000},r=>{let b="";r.on("data",d=>b+=d);r.on("end",()=>{try{const j=JSON.parse(b);process.exit([200,503].includes(r.statusCode)&&j.last_tick&&Date.now()-j.last_tick<20000?0:1)}catch{process.exit(1)}})});
q.on("timeout",()=>q.destroy());q.on("error",()=>process.exit(1));'
healthy() {
  local c ok=0
  for _ in $(seq 1 36); do
    sleep 5
    c=$(dc ps -q pulsewatch); [[ -n "$c" ]] || continue
    [[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$c")" == 'true 0' ]] || continue
    if docker exec "$c" node -e "$probe_js" 2>/dev/null; then ok=$((ok + 1)); [[ $ok -ge 2 ]] && return 0; fi
  done
  return 1
}

# --- 5. Запуск и проверка; при ошибке — полный откат (данные, образ, код) ---
dc up -d --no-build --remove-orphans >/dev/null
if healthy; then
  printf '%s\n' "$version" > "$STATE/version"
  printf '%s\n' "$version" > "$STATE/max_version"
  printf '%s\n' "$commit" > "$STATE/commit"
  rm -f "$STATE/bad_version"
  # Сам апдейтер обновляется из нового (подписанного) релиза; ключ и юниты — только установщиком
  [[ -f "$DIR/deploy/update/hub-update.sh" ]] && install -m 755 "$DIR/deploy/update/hub-update.sh" /usr/local/sbin/stackwatch-hub-update
  [[ -f "$DIR/deploy/update/verify-release.mjs" ]] && install -m 644 "$DIR/deploy/update/verify-release.mjs" "$LIB/verify-release.mjs"
  log "Готово: хаб обновлён $current -> $version. Бэкап: $BACKUPS/$backup"
  exit 0
fi

log "Новая версия $version не прошла проверку здоровья — откат." >&2
dc logs --no-color --tail 40 pulsewatch >&2 || true
dc stop -t 30 pulsewatch >/dev/null || true
docker run --rm --network none --user 0:0 -v "$vol:/data" -v "$BACKUPS:/b:ro" --entrypoint sh stackwatch-rollback:prev \
  -c 'find /data -mindepth 1 -delete && tar xzpf "/b/$1" -C /data' sh "$backup" || log 'ВНИМАНИЕ: не удалось вернуть данные из бэкапа, сделайте это вручную (docs/auto-update.md).' >&2
docker tag stackwatch-rollback:prev "$img_name"
restore_code
dc up -d --no-build --remove-orphans >/dev/null
printf '%s\n' "$version" > "$STATE/bad_version"
if healthy; then die "откат на прежнюю версию выполнен, $version помечен как неудачный"; fi
die 'после отката хаб тоже не поднялся — нужна ручная проверка: docker compose logs pulsewatch'
