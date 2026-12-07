#!/usr/bin/env bash
# Stage an exact Git release without editing the local checkout. Run over SSH.
set -Eeuo pipefail
umask 077
die() { printf 'Upgrade stopped: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 1 ]] || die "usage: bash tools/private-upgrade.sh <verified Git ref>"
for tool in docker git python3 curl tar flock; do
  command -v "$tool" >/dev/null || die "missing command: $tool"
done
root="$(git rev-parse --show-toplevel)"
cd "$root"
release="$(git rev-parse --verify --end-of-options "$1^{commit}")"
state_home="${DMS_UPGRADE_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/deadmanswitch-upgrades}"
mkdir -p "$state_home"
exec 9>"$state_home/upgrade.lock"
flock -n 9 || die "another upgrade is running"

old="$(docker compose ps -q console)"
[[ "$old" =~ ^[a-f0-9]{12,64}$ ]] || die "expected one running Compose console in the existing checkout"
project="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$old")"
mount="$(docker inspect --format '{{range .Mounts}}{{println .Type .Name .Destination}}{{end}}' "$old")"
[[ "$project" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "cannot verify Compose project"
[[ "$mount" =~ ^volume\ ([A-Za-z0-9][A-Za-z0-9_.-]*)\ /data$ ]] || die "expected exactly one named /data volume"
volume="${BASH_REMATCH[1]}"
docker volume inspect "$volume" >/dev/null

work="$(mktemp -d "$state_home/${release:0:12}.XXXXXXXX")"
# The staging directory is private. Preserve tracked file modes inside it so
# Docker's unprivileged runtime user can read the packaged Python/JS files.
git archive "$release" | tar -x -p -f - -C "$work"
for name in DMS_SWITCHES_FILE DMS_TOTP_FILE DMS_CHECKIN_KEY_FILE DMS_MOBILE DMS_MOBILE_HOST \
  DMS_MOBILE_TOTP_FILE DMS_INBOUND_BRIDGE_KEY_FILE DMS_SMS_NUMBER DMS_EMAIL_RECIPIENT DMS_REMINDER_LEAD; do
  prior="$(docker exec "$old" python -c 'import os,sys;print(os.getenv(sys.argv[1], ""))' "$name")"
  printf -v "$name" '%s' "$prior"
  export "$name"
done
cat > "$work/existing-volume.yaml" <<YAML
volumes:
  deadman_data:
    external: true
    name: $volume
YAML
stage=(docker compose -p "$project" --project-directory "$work" -f "$work/compose.yaml" -f "$work/existing-volume.yaml")
"${stage[@]}" config --format json | python3 -c '
import json, sys
s=json.load(sys.stdin)["services"]["console"]
p=s.get("ports", [])
if len(p) != 1 or (p[0].get("host_ip"), str(p[0].get("published")), p[0].get("target")) != ("127.0.0.1", "8765", 8765):
    raise SystemExit("Expected localhost-only port 8765")'
"${stage[@]}" build console
"${stage[@]}" run --rm --no-deps --entrypoint python console -c '
import os
from console_app import read_key, read_switches
from deadman import doctor
from owner_totp import read_seed
read_key("/data/admin.key")
for variable, check in (("DMS_SWITCHES_FILE", read_switches), ("DMS_TOTP_FILE", read_seed),
                        ("DMS_CHECKIN_KEY_FILE", read_key), ("DMS_MOBILE_TOTP_FILE", read_seed),
                        ("DMS_INBOUND_BRIDGE_KEY_FILE", read_key)):
    if os.environ.get(variable):
        check(os.environ[variable])
if not doctor("/data/deadman.sqlite3")["ok"]:
    raise SystemExit("Replacement could not validate existing database")
'
[[ "$(docker compose ps -q console)" == "$old" ]] || die "running service changed during the build"
# Do not knowingly interrupt an armed timer. Keep this console idle during the upgrade.
key_fingerprint() {
  docker exec "$1" python -c 'import hashlib; print(hashlib.sha256(open("/data/admin.key","rb").read()).hexdigest())'
}
prior_key="$(key_fingerprint "$old")"
list="$(docker exec -i "$old" python - <<'PY'
import os
from pathlib import Path
from deadman import operate
paths = [Path("/data/deadman.sqlite3")]
if os.environ.get("DMS_SWITCHES_FILE"):
    from console_app import read_switches
    paths.extend(item.path for item in read_switches(os.environ["DMS_SWITCHES_FILE"]))
for path in paths:
    path = path.resolve(strict=True)
    if not path.is_relative_to("/data") or "\n" in str(path):
        raise SystemExit("Unrecognized switch database location")
    if operate(path, "status", 0)["state"] in ("armed", "grace"):
        raise SystemExit("Pause all switches before upgrading")
    print(path)
PY
)"
counter=0
while IFS= read -r db; do
  [[ "$db" == /data/* ]] || die "unrecognized database location"
  ((counter+=1))
  target="/data/preupgrade-${work##*/}-$counter.sqlite3"
  docker exec "$old" python /app/deadman.py --db "$db" backup --to "$target" >/dev/null
  docker cp "$old:$target" "$work/backup-$counter.sqlite3" >/dev/null
  chmod 600 "$work/backup-$counter.sqlite3"
done <<< "$list"
printf 'Saved %s private database snapshot(s) in %s.\n' "$counter" "$work"
printf 'Switching to localhost-only 127.0.0.1:8765; the old LAN URL will stop working.\n'
"${stage[@]}" up -d --no-build console
curl -fsS --retry 12 --retry-all-errors --retry-delay 1 --max-time 3 http://127.0.0.1:8765/ |
  grep -o 'Sign in' >/dev/null || {
    "${stage[@]}" logs --tail 20 --no-color console >&2 || true
    die "replacement did not answer; backups are in $work (no automatic LAN rollback)"
  }
current="$("${stage[@]}" ps -q console)"
[[ "$current" =~ ^[a-f0-9]{12,64}$ ]] || die "replacement container not found"
[[ "$(key_fingerprint "$current")" == "$prior_key" ]] || die "replacement admin key did not match"
printf 'Verified the sign-in page. Existing DB volume and admin key were retained.\n'
