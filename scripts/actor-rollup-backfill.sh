#!/usr/bin/env bash
# Заполняет прошлое свёртков events_actor_hourly (0046) и events_web_hourly (0047)
# из events и отмечает в rollup_state, с какого часа свёрток полон (backfill_from).
# MV пишет строки только с момента миграции; до заполнения консоль читает более
# ранние часы из events, после — из свёртка (сотни тысяч строк вместо сотен
# миллионов).
#
#   ./scripts/actor-rollup-backfill.sh              # последние 30 суток (окна консоли)
#   ./scripts/actor-rollup-backfill.sh --days 7     # глубже/мельче
#   ./scripts/actor-rollup-backfill.sh --check      # только сверка всего диапазона, без записи
#
# Коды выхода: 0 — готово (или --check без расхождений), 1 — ошибка или расхождения
# при --check, 75 — час миграции ещё не закрыт, запустить позже.
#
# Идёт сутками от конца часа mv_since назад. Для каждых суток сверяет по часам и
# слотам число событий в events с суммой в свёртке; расходящиеся часы удаляет из
# свёртка (если там что-то есть) и вставляет заново тем же SELECT, что у MV (текст
# берётся из system.tables, поэтому не расходится с миграцией), затем сверяет ещё раз.
# backfill_from сдвигается на начало суток только после успешной сверки, вместе с
# отметкой backfill_to (час mv_since, от которого сверено) — прерванный запуск
# продолжается с того же места, повторный ничего не меняет.
# Часы после часа mv_since не трогаются: их пишет MV. Сам час mv_since MV заполнил
# частично — сверка находит его и пересобирает целиком, но только когда он закрыт
# с запасом 15 минут (опоздавшие события на argus1 — до ~5 мин): иначе событие
# попало бы и в MV, и во вставку. Раньше — выход с кодом 75 без записи.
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
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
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
# Потолок одной вставки заполнения: меньше общего лимита сервера, чтобы приёму событий
# всегда оставалась память; сверх max_bytes_before_external_group_by — сброс на диск.
# Пустое значение — без потолка (SETTINGS не добавляется). Значение уходит в SQL как есть:
# переменную задаёт оператор хоста, не внешний ввод.
INSERT_SETTINGS="${ARGUS_BACKFILL_INSERT_SETTINGS-max_memory_usage = 1200000000, max_bytes_before_external_group_by = 500000000, max_threads = 2}"
with_settings() { if [ -n "$INSERT_SETTINGS" ]; then printf '%s SETTINGS %s' "$1" "$INSERT_SETTINGS"; else printf '%s' "$1"; fi; }
q() {
  if [ -n "${ARGUS_BACKFILL_CH:-}" ]; then
    printf '%s' "$1" | $ARGUS_BACKFILL_CH
  else
    printf '%s' "$1" | docker compose exec -T -e CLICKHOUSE_PASSWORD clickhouse \
      clickhouse-client --user "${CLICKHOUSE_USER:-argus}" -d argus --max_execution_time 0
  fi
}

# Сверка часа — по каждому слоту отдельно: в events_actor_hourly событие лежит в строке
# каждого своего непустого слота (1 actor_name, 2 lowerUTF8(actor_name), 3 src_ip,
# 4 lowerUTF8(node)), и сумма слота за час обязана равняться числу событий часа с
# непустым ключом этого слота. Оборванная вставка (часть блоков записана) даёт
# недостачу хотя бы в одном слоте — такой час пересобирается целиком.
src_filter() {
  case "$1" in
    events_actor_hourly) echo "(actor_name != '' OR src_ip != '' OR node != '')" ;;
    events_web_hourly) echo "action IN ('proxy.access', 'http.attack', 'http.request')" ;;
  esac
}
src_counts() {
  case "$1" in
    events_actor_hourly) echo "[countIf(actor_name != ''), countIf(actor_name != ''), countIf(src_ip != ''), countIf(node != '')]" ;;
    events_web_hourly) echo "[count()]" ;;
  esac
}
dst_counts() {
  case "$1" in
    events_actor_hourly) echo "[sumIf(events, slot = 1), sumIf(events, slot = 2), sumIf(events, slot = 3), sumIf(events, slot = 4)]" ;;
    events_web_hourly) echo "[sum(events)]" ;;
  esac
}

# Часы [a, b) (unix-секунды), где events и свёрток расходятся хотя бы в одном слоте:
# «час строк_в_свёртке» (второе поле — есть ли что удалять перед пересборкой).
diff_hours() {
  local t="$1" a="$2" b="$3"
  q "SELECT toUnixTimestamp(h), arraySum(r.n) FROM (
       SELECT toDateTime(toStartOfHour(ts), 'UTC') AS h, $(src_counts "$t") AS n FROM argus.events
       WHERE ts >= toDateTime64($a, 3, 'UTC') AND ts < toDateTime64($b, 3, 'UTC') AND $(src_filter "$t")
       GROUP BY h) AS e
     FULL OUTER JOIN (
       SELECT hour AS h, $(dst_counts "$t") AS n FROM argus.$t
       WHERE hour >= toDateTime($a, 'UTC') AND hour < toDateTime($b, 'UTC')
       GROUP BY h) AS r USING (h)
     WHERE e.n != r.n ORDER BY h
     $([ -n "$INSERT_SETTINGS" ] && printf 'SETTINGS %s' "$INSERT_SETTINGS") FORMAT TSV"
}

day() { date -u -d "@$1" +%F 2>/dev/null || echo "$1"; }

backfill() {
  local t="$1" mv="mv_$1" src cols state since from to upper cutoff lower day_lo day_hi sel hours list n tries bad=0 failed err h
  state="$(q "SELECT key, toUnixTimestamp(argMax(at, updated_at)) FROM argus.rollup_state
              WHERE name = '$t' GROUP BY key FORMAT TSV")"
  since="$(awk '$1 == "mv_since" {print $2}' <<<"$state")"
  from="$(awk '$1 == "backfill_from" {print $2}' <<<"$state")"
  to="$(awk '$1 == "backfill_to" {print $2}' <<<"$state")"
  [ -n "$since" ] || { echo "backfill: $t: нет mv_since в rollup_state — миграции 0046/0047 не применены" >&2; return 1; }

  # Заполнение идёт от конца часа mv_since (с него пишет MV; сам час MV заполнил
  # частично) назад. Пока этот час не закрылся с запасом 15 минут на опоздавшие
  # события, сверять его нечем — запуск откладывается целиком, а не пропускает час.
  upper=$(( since / 3600 * 3600 + 3600 ))
  lower=$(( (upper / 86400 - DAYS) * 86400 ))
  cutoff="$(q "SELECT toUnixTimestamp(toStartOfHour(now() - INTERVAL 15 MINUTE))")"
  if [ "$cutoff" -lt "$upper" ]; then
    echo "backfill: $t: час миграции ещё не закрыт — запустите после $(date -u -d "@$(( upper + 900 ))" '+%F %H:%M UTC' 2>/dev/null || echo "$(( upper + 900 ))")" >&2
    return 75
  fi
  # Продолжать с backfill_from можно, только если прежний запуск начинал от этого же
  # часа mv_since (backfill_to); иначе (повторная миграция сдвинула mv_since, старая
  # запись без отметки) — сверка заново от верха. --check сверяет весь диапазон.
  if [ "$CHECK" = 0 ] && [ -n "$from" ] && [ "${to:-0}" -ge "$upper" ]; then
    [ "$from" -le "$lower" ] && { echo "$t: уже заполнено с $(day "$from")"; return 0; }
    [ "$from" -lt "$upper" ] && upper="$from"
  fi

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
        echo "$t: $(day "$day_lo"): расходятся часов: $n"
        bad=1
        break
      fi
      tries=$(( tries + 1 ))
      [ "$tries" -le 3 ] || { echo "backfill: $t: сутки $(day "$day_lo") не сходятся после 3 попыток" >&2; return 1; }
      list="$(awk '{printf "%stoDateTime(%s, '"'UTC'"')", (NR>1?",":""), $1}' <<<"$hours")"
      # В свёртке уже есть строки этих часов (час mv_since, оборванная вставка) —
      # убрать их перед пересборкой, иначе суммы удвоятся.
      if awk '$2 != 0 {f=1} END {exit !f}' <<<"$hours"; then
        q "ALTER TABLE argus.$t DELETE WHERE hour IN ($list) SETTINGS mutations_sync = 2"
      fi
      # По часу за вставку и с потолком памяти: сутки одним INSERT на argus1 (всплеск
      # NetFlow 22.11) упирались в общий лимит ClickHouse, и OvercommitTracker задевал
      # вставки коллектора. Группировка сверх потолка уходит на диск, а не в память.
      # Упавший час не прячется: он печатается с причиной (stderr clickhouse-client выше),
      # остальные часы суток всё равно пересобираются, а повтор возьмёт только упавшие.
      # Ошибка не по памяти (синтаксис, неизвестная настройка) повтором не лечится — стоп.
      failed=0
      while read -r h _; do
        src="FROM (SELECT $cols FROM argus.events WHERE toDateTime(toStartOfHour(ts), 'UTC') = toDateTime($h, 'UTC')"
        src+=" AND ts >= toDateTime64($h, 3, 'UTC') AND ts < toDateTime64($(( h + 3600 )), 3, 'UTC'))"
        if ! err="$(q "$(with_settings "INSERT INTO argus.$t ${sel/FROM argus.events/$src}")" 2>&1 >/dev/null)"; then
          failed=$(( failed + 1 ))
          echo "backfill: $t: час $(date -u -d "@$h" '+%F %H:00' 2>/dev/null || echo "$h") не вставлен (SETTINGS: ${INSERT_SETTINGS:-нет}): $(head -c 300 <<<"$err" | tr '\n' ' ')" >&2
          grep -q 'Code: 241' <<<"$err" || { echo "backfill: ошибка не из-за памяти — повтор не поможет" >&2; return 1; }
        fi
      done <<<"$hours"
      echo "$t: $(day "$day_lo"): пересобрано часов: $(( n - failed )), не вставлено: $failed"
    done
    # Обе отметки одной вставкой: backfill_to — час mv_since, от которого сверено без
    # пропусков; консоль верит backfill_from, только если backfill_to не раньше её часа.
    if [ "$CHECK" = 0 ]; then
      q "INSERT INTO argus.rollup_state (name, key, at) VALUES
           ('$t', 'backfill_from', toDateTime64($day_lo, 3, 'UTC')),
           ('$t', 'backfill_to', toDateTime64($(( since / 3600 * 3600 + 3600 )), 3, 'UTC'))"
    fi
    day_hi="$day_lo"
  done
  if [ "$CHECK" = 1 ]; then
    [ "$bad" = 0 ] && echo "$t: сверено с $(day "$lower"), расхождений нет"
    return "$bad"
  fi
  echo "$t: готово, свёрток полон с $(day "$lower")"
}

rc=0
backfill events_actor_hourly || rc=$?
backfill events_web_hourly || { r=$?; [ "$rc" = 0 ] && rc=$r; }
exit "$rc"
