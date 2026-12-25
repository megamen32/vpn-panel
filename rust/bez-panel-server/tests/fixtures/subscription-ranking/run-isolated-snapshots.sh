#!/usr/bin/env bash
# Run only the SQLx snapshot acceptance test on a fresh isolated Unix socket.
set -euo pipefail
umask 077
test "$(id -u)" -ne 0
test "$#" -eq 1
mode="$1"
if [[ "$mode" != --capture-legacy && "$mode" != --capture-quality && "$mode" != --capture-plain-native && "$mode" != --capture-full-scores && "$mode" != --capture-smart-dns-mutation ]]; then
  binary=$(realpath "$mode")
  case "$(basename "$binary")" in subscription_ranking_snapshots-*) ;; *) exit 2;; esac
  test -x "$binary"
fi
pg=/usr/lib/postgresql/18/bin
base=$(cd "$(dirname "$0")" && pwd -P)
root=$(mktemp -d /tmp/bezvpn-rank-pg.XXXXXX)
mkdir "$root/s" "$root/home"
run() { env -i HOME="$root/home" LANG=C PATH=/usr/bin:/bin "$@"; }
cleanup() (
  set +e
  if test -f "$root/data/postmaster.pid"; then
    run "$pg/pg_ctl" -D "$root/data" -m fast -w -t 8 stop >/dev/null 2>&1 || return 1
  fi
  case "$root" in /tmp/bezvpn-rank-pg.*) rm -rf -- "$root";; esac
)
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
run timeout -k 2s 20s nice -n 10 "$pg/initdb" -D "$root/data" -U rank_fixture_owner \
  --auth-local=trust --auth-host=reject --encoding=UTF8 --no-locale --nosync > "$root/init.log"
cat >> "$root/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$root/s'
port = 55443
# Combined native process plus independent fixture observer, with reserved slots.
max_connections = 8
shared_buffers = '16MB'
fsync = off
CONF
run "$pg/pg_ctl" -D "$root/data" -w -t 10 -l "$root/server.log" start >&2
test -S "$root/s/.s.PGSQL.55443"
run timeout 5s "$pg/psql" -X -w -q -v ON_ERROR_STOP=1 \
  -h "$root/s" -p 55443 -U rank_fixture_owner -d postgres -f "$base/isolated-snapshots.sql"
touch "$root/.bezvpn-disposable-rank-pg"
if [[ "$mode" == --capture-legacy ]]; then
  repo=$(git -C "$base" rev-parse --show-toplevel)
  run timeout -k 2s 20s "$repo/node_modules/.bin/tsx" "$base/capture-legacy-node.mjs" "$root"
elif [[ "$mode" == --capture-smart-dns-mutation ]]; then
  repo=$(git -C "$base" rev-parse --show-toplevel)
  run timeout -k 2s 20s "$repo/node_modules/.bin/tsx" "$base/capture-smart-dns-mutation.mjs" "$root"
elif [[ "$mode" == --capture-full-scores ]]; then
  repo=$(git -C "$base" rev-parse --show-toplevel)
  run timeout -k 2s 20s "$repo/node_modules/.bin/tsx" "$base/capture-full-scores.mjs" "$root"
elif [[ "$mode" == --capture-quality ]]; then
  repo=$(git -C "$base" rev-parse --show-toplevel)
  run timeout -k 2s 20s "$repo/node_modules/.bin/tsx" "$base/capture-quality.mjs" "$root"
elif [[ "$mode" == --capture-plain-native ]]; then
  repo=$(git -C "$base" rev-parse --show-toplevel)
  run timeout -k 2s 20s "$repo/node_modules/.bin/tsx" "$base/capture-plain-native.mjs" "$root"
else
  run env BEZVPN_RANK_FIXTURE_ROOT="$root" timeout -k 2s 15s "$binary" \
    --ignored --test-threads=1
fi
cleanup
trap - EXIT
