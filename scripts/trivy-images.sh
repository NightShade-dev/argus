#!/usr/bin/env bash
# trivy по всем образам стека, включая сторонние (ClickHouse, busybox): HIGH и CRITICAL,
# в том числе без исправления, — код выхода 1. Список — из docker compose config, поэтому
# новый образ в docker-compose.yml проверяется сам; служебный alpine backup.sh и restore.sh
# compose не знает — он берётся из самих скриптов.
#   scripts/trivy-images.sh               — образы, доступные docker, или из реестра
#   ARGUS_IMAGE_PREFIX=ghcr.io/k1dory/argus APP_VERSION=1.0.0 scripts/trivy-images.sh
set -euo pipefail
cd "$(dirname "$0")/.."
images="$(docker compose --env-file .env.dev -f docker-compose.yml --profile wazuh --profile mcp config --images | sort -u)"
[ -n "$images" ] || { echo "trivy-images: compose не вернул ни одного образа" >&2; exit 1; }
helpers="$(sed -n 's/^ALPINE=.*\(library\/alpine:[^"]*\)"$/docker.io\/\1/p' scripts/backup.sh scripts/restore.sh | sort -u)"
[ -n "$helpers" ] || { echo "trivy-images: не найден образ backup.sh и restore.sh" >&2; exit 1; }
images="$images"$'\n'"$helpers"
trivy image --download-db-only --quiet
fail=0
while IFS= read -r image; do
  echo "→ $image"
  trivy image --quiet --skip-db-update --scanners vuln --severity HIGH,CRITICAL --exit-code 1 "$image" </dev/null || { echo "FAIL: $image"; fail=1; }
done <<<"$images"
exit "$fail"
