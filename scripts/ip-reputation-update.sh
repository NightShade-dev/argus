#!/usr/bin/env bash
# Download complete IPv4 and IPv6 DROP JSONL feeds on the host. The collector
# validates both metadata trailers offline before the file is replaced.
set -euo pipefail

dir=${1:?usage: ip-reputation-update.sh <ASN_DB_DIR> [v4 URL] [v6 URL]}
url4=${2:-https://www.spamhaus.org/drop/drop_v4.json}
url6=${3:-https://www.spamhaus.org/drop/drop_v6.json}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ -d $dir && ! -L $dir ]] || { echo "Не найден каталог репутации" >&2; exit 2; }
dir=$(cd "$dir" && pwd)
dest="$dir/drop.jsonl"
[[ ! -L $dest && ( ! -e $dest || -f $dest ) ]] || { echo "Ожидается обычный файл" >&2; exit 2; }

# Never source the deployment .env. Match the collector's freshness threshold.
age=${IP_REPUTATION_MAX_AGE:-}
if [[ -z $age && -f $root/.env ]]; then
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line =~ ^[[:space:]]*IP_REPUTATION_MAX_AGE[[:space:]]*=[[:space:]]*[\"\']?([^\"\'[:space:]#]*) ]]; then
      age=${BASH_REMATCH[1]}
    fi
  done < "$root/.env"
fi
export IP_REPUTATION_MAX_AGE=${age:-72h}
tmp=$(mktemp "$dir/.iprep.XXXXXX")
trap 'rm -f "$tmp"' EXIT
# Download each stream independently. A failed transfer must not leave a
# retried partial body in the file. The published copyright stays in place.
for url in "$url4" "$url6"; do
  curl -fsSL --proto '=https,file' --proto-redir '=https' --max-filesize 8388608 --max-time 120 -- "$url" >> "$tmp"
done
chmod 0644 "$tmp"
# Serialise the comparison and rename, but not the downloads. Otherwise two
# updaters could both compare against the same file and publish in reverse.
lock="$dir/.iprep.lock"
mkdir "$lock" || { echo "Не удалось занять $lock для обновления" >&2; exit 1; }
trap 'rm -f "$tmp"; rmdir "$lock"' EXIT
[[ ! -L $dest && ( ! -e $dest || -f $dest ) ]] || { echo "Ожидается обычный файл" >&2; exit 2; }
check=("$tmp" --drop)
if [[ -s $dest ]]; then check+=(--current "$dest"); fi
if [[ -n ${COLLECTOR_BIN:-} ]]; then
  rows=$("$COLLECTOR_BIN" reputation-check "${check[@]}")
elif command -v collector >/dev/null 2>&1; then
  rows=$(collector reputation-check "${check[@]}")
elif cid=$(docker compose --project-directory "$root" ps -q collector 2>/dev/null) && [[ -n $cid ]]; then
  img=$(docker inspect -f '{{.Image}}' "$cid")
  # A shared filesystem may cache the inode for drop.jsonl after rename.
  # Read the previous file on the host. Only mount the unique candidate.
  input=/dev/null
  check=(/check.jsonl --drop)
  if [[ -s $dest ]]; then
    input=$dest
    check+=(--current -)
  fi
  rows=$(docker run --rm -i --network none --read-only -e IP_REPUTATION_MAX_AGE \
    -v "$tmp:/check.jsonl:ro" "$img" reputation-check "${check[@]}" < "$input")
else
  echo "Укажите COLLECTOR_BIN или запустите контейнер collector" >&2
  exit 2
fi
[[ $rows =~ ^[1-9][0-9]*$ ]] || { echo "Некорректный результат проверки" >&2; exit 1; }
mv -f "$tmp" "$dest"
echo "$dest — $rows диапазонов"
