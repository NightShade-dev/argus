#!/usr/bin/env bash
# Только отдельный одноразовый сервер. Моделируем потерю строки журнала
# миграций именно в этом контейнере, без подключения к стеку проекта.
set -euo pipefail
cd "$(dirname "$0")/.."
image=clickhouse/clickhouse-server:24.8@sha256:1ffa82edee000a42c09313bd9f1293d94c570aee74babc1b3ca9983a35fa597b
CLICKHOUSE_ENGINE_PASSWORD="$(openssl rand -hex 16)"
export CLICKHOUSE_ENGINE_PASSWORD
cid=$(docker run --rm -d --network none -e CLICKHOUSE_ENGINE_PASSWORD -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 -e CLICKHOUSE_HOST=localhost "$image")
trap 'docker rm -f "$cid" >/dev/null' EXIT
docker cp scripts/migrate.sh "$cid:/migrate.sh"
docker cp clickhouse/migrations "$cid:/migrations"
query() { docker exec "$cid" clickhouse-client --query "$1"; }
migrate() { docker exec "$cid" bash /migrate.sh; }
verify_setting() {
  local data
  data=$(query "SELECT value FROM argus.console_settings WHERE key = 'qa_test' FORMAT TSVRaw")
  [ "$data" = sentinel ] || { echo "потеряно значение qa_test" >&2; return 1; }
}

migrate >/dev/null
query "INSERT INTO argus.console_settings (key, value, updated_by) VALUES ('qa_test', 'sentinel', 'qa')"
before=$(query "SELECT name FROM argus.schema_migrations ORDER BY name")
grep -Fxq '0010_respond_indexes.sql' <<<"$before"
migrate >/dev/null
verify_setting
# После перевыдачи прав движок может записать исключение при закрытии.
docker exec -e CLICKHOUSE_PASSWORD="$CLICKHOUSE_ENGINE_PASSWORD" "$cid" clickhouse-client --user argus_engine --query \
  "INSERT INTO argus.rule_exceptions (rule_id, field, value, reason, incident_id, created_by, active) VALUES ('test-disk', 'node', 'nas', 'test', 'INC-1', 'operator', 1)"
echo "PASS argus_engine записывает исключение"
after=$(query "SELECT name FROM argus.schema_migrations ORDER BY name")
[ "$before" = "$after" ] || { echo "при повторе изменился журнал миграций" >&2; exit 1; }
echo "PASS повторный запуск сохраняет настройки и журнал"

query "ALTER TABLE argus.schema_migrations DELETE WHERE name = '0010_respond_indexes.sql' SETTINGS mutations_sync=1"
rc=0
migrate >/dev/null || rc=$?
verify_setting
[ "$rc" -ne 0 ] || { echo "ожидался отказ при неполном журнале" >&2; exit 1; }
[ "$(query "SELECT count() FROM argus.schema_migrations WHERE name = '0010_respond_indexes.sql'")" = 0 ]
echo "PASS при неполном журнале отказ до удаления данных"

# Даже если сейчас настроек нет, запись из работающей консоли может
# произойти между проверкой и DROP. Уже обновлённую таблицу не заменяем.
query "TRUNCATE TABLE argus.console_settings"
uuid=$(query "SELECT uuid FROM system.tables WHERE database = 'argus' AND name = 'console_settings'")
rc=0
migrate >/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "повторная 0010 на новой схеме без записи в журнале" >&2; exit 1; }
[ "$uuid" = "$(query "SELECT uuid FROM system.tables WHERE database = 'argus' AND name = 'console_settings'")" ]
echo "PASS пустая таблица новой схемы не заменена"
