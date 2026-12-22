#!/usr/bin/env bash
# trivy по всем образам стека, включая сторонние (ClickHouse, busybox): HIGH и CRITICAL,
# в том числе без исправления, — код выхода 1. Список — из docker compose config, поэтому
# новый образ в docker-compose.yml проверяется сам. backup.sh и restore.sh берут тот же busybox.
# В library/busybox нет базы пакетов: trivy его не видит, «0 уязвимостей» ничего бы не значило.
# Он допущен явно (без сети, только наши команды); другой такой образ — ошибка.
#   scripts/trivy-images.sh               — образы, доступные docker, или из реестра
#   ARGUS_IMAGE_PREFIX=ghcr.io/k1dory/argus APP_VERSION=1.0.0 scripts/trivy-images.sh
set -euo pipefail
cd "$(dirname "$0")/.."
images="$(docker compose --env-file .env.dev -f docker-compose.yml --profile wazuh --profile mcp config --images | sort -u)"
[ -n "$images" ] || { echo "trivy-images: compose не вернул ни одного образа" >&2; exit 1; }
trivy image --download-db-only --quiet
fail=0
while IFS= read -r image; do
  echo "→ $image"
  pkgs="$(trivy image --quiet --skip-db-update --scanners vuln --list-all-pkgs --format json "$image" </dev/null | jq '[.Results[]?.Packages[]?] | length')" || pkgs=0
  if [ "${pkgs:-0}" -eq 0 ]; then
    case "$image" in
      */library/busybox:*) echo "  не проверяется: нет базы пакетов" ;;
      *) echo "FAIL: $image — trivy не нашёл ни одного пакета"; fail=1 ;;
    esac
    continue
  fi
  trivy image --quiet --skip-db-update --scanners vuln --severity HIGH,CRITICAL --exit-code 1 "$image" </dev/null || { echo "FAIL: $image"; fail=1; }
done <<<"$images"
exit "$fail"
