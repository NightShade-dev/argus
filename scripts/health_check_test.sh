#!/usr/bin/env bash
# Проверяем реальный скрипт с подменой только docker compose ps и задержки.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" HEALTH_FIXTURE="$tmp"
cat >"$tmp/docker" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$*" = "compose -f example.yml ps --all --format json" ] || exit 2
if [ -e "$HEALTH_FIXTURE/first" ]; then
  cat "$HEALTH_FIXTURE/first"
  rm "$HEALTH_FIXTURE/first"
else
  cat "$HEALTH_FIXTURE/ps"
fi
STUB
printf '#!/bin/sh\nexit 0\n' >"$tmp/sleep"
chmod +x "$tmp/docker" "$tmp/sleep"
check() { bash scripts/health-check.sh -f example.yml; }
reject() {
  printf '%s\n' "$1" >"$tmp/ps"
  if check >"$tmp/log" 2>&1; then echo "ошибочный успех: $1" >&2; exit 1; fi
}
healthy=$(jq -nc '["clickhouse","collector","engine","web"][] | {Service:.,State:"running",Health:"healthy"}')
printf '%s\n' "$healthy" >"$tmp/ps"
check
jq -s . <<<"$healthy" >"$tmp/ps"
sed 's/healthy/starting/' <<<"$healthy" >"$tmp/first"
check
[ ! -e "$tmp/first" ]
reject "$(grep -v 'engine' <<<"$healthy")"
reject "$(sed '/collector/s/healthy/unhealthy/' <<<"$healthy")"
reject "$(sed '/web/s/running/exited/' <<<"$healthy")"
reject "$(sed '/clickhouse/s/healthy/starting/' <<<"$healthy")"
reject "$(sed '/engine/s/healthy//' <<<"$healthy")"
reject ""
echo "PASS health-check"
