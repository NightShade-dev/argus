#!/usr/bin/env bash
# Дополнительные параметры Docker Compose передаются как есть, например
# ./scripts/health-check.sh --env-file .env.dev -f docker-compose.yml -f docker-compose.dev.yml
set -euo pipefail
# У engine и collector первый замер через 30 с. Ждём до 90 с, пока они
# стартуют. Отсутствие контейнера или healthcheck успехом не считается.
for attempt in {1..31}; do
  # Compose возвращает JSON Lines либо массив. Проверяем каждую реплику.
  pending=$(docker compose "$@" ps --all --format json | jq -sr '
    flatten as $rows |
    ["clickhouse", "collector", "engine", "web"][] as $svc |
    [$rows[] | select(.Service == $svc)] as $matches |
    if ($matches | length) == 0 then "\($svc) missing"
    else $matches[] | select(.State != "running" or .Health != "healthy") |
      "\($svc) \(.State) \(.Health // "-")"
    end')
  if [ -z "$pending" ]; then
    echo "health-check OK — clickhouse, collector, engine, web"
    exit 0
  fi
  printf '%s\n' "$pending" >&2
  if [ "$attempt" -eq 31 ] || grep -qv ' running starting$' <<<"$pending"; then exit 1; fi
  sleep 3
done
