#!/usr/bin/env bash
# GitHub Actions only: exercise the real upgrade on a disposable Compose project.
set -euo pipefail
umask 077
export COMPOSE_PROJECT_NAME=dms-upgrade-ci
home="$(mktemp -d)"
export DMS_UPGRADE_HOME="$home/stage"
custom="$home/old-port.yaml"
cat >"$custom" <<'YAML'
services:
  console:
    ports: !override
      - "127.0.0.1:9052:8765"
YAML
dc=(docker compose -f compose.yaml -f "$custom")
trap '"${dc[@]}" down -t 1 -v; rm -rf "$home"' EXIT
# The wrapper discovers the running service by project label.
"${dc[@]}" build
"${dc[@]}" run --rm --entrypoint python console /app/deadman.py --db /data/deadman.sqlite3 init --interval 82 --grace 7
key="$("${dc[@]}" run --rm console keygen --out /data/admin.key)"
"${dc[@]}" up -d
old="$(docker compose ps -q console)"
test -n "$old"
bash tools/private-upgrade.sh HEAD
new="$(docker compose ps -q console)"
test "$old" != "$new"
test "$(docker port "$new" 8765/tcp)" = '127.0.0.1:8765'
test "$(docker exec "$new" cat /data/admin.key)" = "$key"
docker exec "$new" python /app/deadman.py --db /data/deadman.sqlite3 status |
  python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["interval_seconds"] == 82 and d["grace_seconds"] == 7'
count="$(find "$DMS_UPGRADE_HOME" -name 'backup-1.sqlite3' | wc -l)"
test "$count" -eq 1
base=http://127.0.0.1:8765
curl -fsS -c "$home/cookies" -H "Origin: $base" --data-urlencode "key=$key" "$base/login"
curl -fsS -b "$home/cookies" "$base/" | grep -o 'Encrypted vault'
