#!/usr/bin/env bash
# Заполняет прошлое свёртков events_actor_hourly (0046) и events_web_hourly (0047)
# из events и отмечает в rollup_state, с какого часа свёрток полон (backfill_from).
# MV пишет строки только с момента миграции; до заполнения консоль читает более
# ранние часы из events, после — из свёртка (сотни тысяч строк вместо сотен
# миллионов).
#
#   ./scripts/actor-rollup-backfill.sh              # последние 30 суток (окна консоли)
#   ./scripts/actor-rollup-backfill.sh --days 7     # глубже/мельче
#   ./scripts/actor-rollup-backfill.sh --check      # только сверка, без записи
#
# Идёт сутками от mv_since назад. Для каждых суток сверяет по часам число событий в
# events с суммой в свёртке; расходящиеся часы удаляет из свёртка (если там что-то
# есть) и вставляет заново тем же SELECT, что у MV (текст берётся из system.tables,
# поэтому не расходится с миграцией), затем сверяет ещё раз. backfill_from
# сдвигается на начало суток только после успешной сверки — прерванный запуск
# продолжается с того же места, повторный ничего не меняет.
# Часы новее начала часа mv_since не трогаются: их пишет MV. Час самого mv_since
# MV заполнил частично — сверка находит его и пересобирает целиком. Последние
# 15 минут не трогаются: опоздавшие события (на argus1 до ~5 мин) попали бы и в MV,
# и во вставку.
#
# Запускать на хосте стека из каталога проекта (как backup.sh): clickhouse-client
# внутри контейнера, админ из .env (CLICKHOUSE_USER/CLICKHOUSE_PASSWORD); пароль
# передаётся окружением, в argv и вывод не попадает. Один запуск за раз (flock).
set -euo pipefail
shopt -s inherit_errexit

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
[ -f .env ] && set -a && . ./.env && set +a

DAYS=30 CHECK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --days) DAYS="${2:-}"; shift 2 ;;
    --check) CHECK=1; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "backfill: неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done
[[ "$DAYS" =~ ^[0-9]{1,3}$ ]] && [ "$DAYS" -ge 1 ] && [ "$DAYS" -le 180 ] \
  || { echo "backfill: --days — целое 1..180" >&2; exit 2; }

if command -v flock >/dev/null 2>&1; then
  exec 9<"$ROOT"
  flock -n 9 || { echo "backfill: уже идёт другой запуск" >&2; exit 1; }
fi

# ARGUS_BACKFILL_CH — замена клиента для проверки скрипта без docker compose
# (команда, читающая SQL из stdin).
export CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD:-}"
q() {
  if [ -n "${ARGUS_BACKFILL_CH:-}" ]; then
    printf '%s' "$1" | $ARGUS_BACKFILL_CH
  else
    printf '%s' "$1" | docker compose exec -T -e CLICKHOUSE_PASSWORD clickhouse \
      clickhouse-client --user "${CLICKHOUSE_USER:-argus}" -d argus --max_execution_time 0
  fi
}

# Число событий, которые свёрток обязан учесть, и та же сумма в свёртке — по часам.
# В events_actor_hourly событие лежит в строке каждого непустого слота; каждое
# считается один раз — в строке первого непустого (1 actor_name, 3 src_ip, 4 node).
src_filter() {
  case "$1" in
    events_actor_hourly) echo "(actor_name != '' OR src_ip != '' OR node != '')" ;;
    events_web_hourly) echo "action IN ('proxy.access', 'http.attack', 'http.request')" ;;
  esac
}
dst_filter() {
  case "$1" in
    events_actor_hourly) echo "slot = multiIf(actor_name != '', 1, src_ip != '', 3, 4)" ;;
    events_web_hourly) echo "1" ;;
  esac
}

# Часы [a, b) (unix-секунды), где events и свёрток расходятся: «час events свёрток».
diff_hours() {
  local t="$1" a="$2" b="$3"
  q "SELECT toUnixTimestamp(h), e.n, r.n FROM (
       SELECT toDateTime(toStartOfHour(ts), 'UTC') AS h, count() AS n FROM argus.events
       WHERE ts >= toDateTime64($a, 3, 'UTC') AND ts < toDateTime64($b, 3, 'UTC') AND $(src_filter "$t")
       GROUP BY h) AS e
     FULL OUTER JOIN (
       SELECT hour AS h, sum(events) AS n FROM argus.$t
       WHERE hour >= toDateTime($a, 'UTC') AND hour < toDateTime($b, 'UTC') AND $(dst_filter "$t")
       GROUP BY h) AS r USING (h)
     WHERE e.n != r.n ORDER BY h FORMAT TSV"
}

backfill() {
  local t="$1" mv="mv_$1" src cols state since from upper cutoff lower day_lo day_hi sel hours list n tries
  state="$(q "SELECT key, toUnixTimestamp(argMax(at, updated_at)) FROM argus.rollup_state
              WHERE name = '$t' GROUP BY key FORMAT TSV")"
  since="$(awk '$1 == "mv_since" {print $2}' <<<"$state")"
  from="$(awk '$1 == "backfill_from" {print $2}' <<<"$state")"
  [ -n "$since" ] || { echo "backfill: $t: нет mv_since в rollup_state — миграции 0046/0047 не применены" >&2; return 1; }

  # Верхняя граница — конец часа mv_since (его MV заполнил частично), но не позже
  # начала часа «сейчас − 15 минут».
  cutoff="$(q "SELECT toUnixTimestamp(toStartOfHour(now() - INTERVAL 15 MINUTE))")"
  upper=$(( since / 3600 * 3600 + 3600 ))
  [ "$upper" -gt "$cutoff" ] && upper="$cutoff"
  lower=$(( (upper / 86400 - DAYS) * 86400 ))
  [ -n "$from" ] && [ "$from" -lt "$upper" ] && upper="$from"
  [ -n "$from" ] && [ "$from" -le "$lower" ] && { echo "$t: уже заполнено с $(date -u -d "@$from" '+%F %H:00' 2>/dev/null || echo "$from")"; return 0; }

  sel="$(q "SELECT as_select FROM system.tables WHERE database = 'argus' AND name = '$mv' FORMAT TSVRaw")"
  [ "$(grep -o 'FROM argus.events' <<<"$sel" | wc -l | tr -d ' ')" = 1 ] \
    || { echo "backfill: $t: неожиданный текст $mv (ожидался один FROM argus.events)" >&2; return 1; }

  # Все колонки events явно: «*» не отдаёт MATERIALIZED (event_id — в версии argMax).
  cols="$(q "SELECT arrayStringConcat(groupArray(concat('\`', name, '\`')), ', ') FROM system.columns
             WHERE database = 'argus' AND table = 'events' AND default_kind != 'ALIAS' FORMAT TSVRaw")"

  day_hi="$upper"
  while [ "$day_hi" -gt "$lower" ]; do
    day_lo=$(( (day_hi - 1) / 86400 * 86400 ))
    [ "$day_lo" -lt "$lower" ] && day_lo="$lower"
    tries=0
    while :; do
      hours="$(diff_hours "$t" "$day_lo" "$day_hi")"
      [ -z "$hours" ] && break
      n="$(wc -l <<<"$hours" | tr -d ' ')"
      if [ "$CHECK" = 1 ]; then
        echo "$t: $(date -u -d "@$day_lo" +%F 2>/dev/null || echo "$day_lo"): расходятся часов: $n"
        break
      fi
      tries=$(( tries + 1 ))
      [ "$tries" -le 3 ] || { echo "backfill: $t: сутки $day_lo не сходятся после 3 попыток" >&2; return 1; }
      list="$(awk '{printf "%stoDateTime(%s, '"'UTC'"')", (NR>1?",":""), $1}' <<<"$hours")"
      # В свёртке уже есть строки этих часов (час mv_since, прерванная вставка) —
      # убрать их перед пересборкой, иначе суммы удвоятся.
      if awk '$3 != 0 {f=1} END {exit !f}' <<<"$hours"; then
        q "ALTER TABLE argus.$t DELETE WHERE hour IN ($list) SETTINGS mutations_sync = 2"
      fi
      src="FROM (SELECT $cols FROM argus.events WHERE toDateTime(toStartOfHour(ts), 'UTC') IN ($list)"
      src+=" AND ts >= toDateTime64($day_lo, 3, 'UTC') AND ts < toDateTime64($day_hi, 3, 'UTC'))"
      q "INSERT INTO argus.$t ${sel/FROM argus.events/$src}"
      echo "$t: $(date -u -d "@$day_lo" +%F 2>/dev/null || echo "$day_lo"): пересобрано часов: $n"
    done
    if [ "$CHECK" = 0 ]; then
      q "INSERT INTO argus.rollup_state (name, key, at) VALUES ('$t', 'backfill_from', toDateTime64($day_lo, 3, 'UTC'))"
    fi
    day_hi="$day_lo"
  done
  echo "$t: готово, свёрток полон с $(date -u -d "@$lower" +%F 2>/dev/null || echo "$lower")"
}

backfill events_actor_hourly
backfill events_web_hourly
