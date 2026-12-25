#!/usr/bin/env bash
set -euo pipefail

lab=$(realpath "${1:?pass an existing private HDD evidence directory}")
binary=$(realpath "${2:?pass the isolated subscription_sqlx_pg test executable}")
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
fixtures="$repo/rust/bez-panel-server/tests/disposable_pg"
root=/mnt/seagate-exos-6tb/gptadmin-mcp-qa-20261209/.tmp
case "$lab" in "$root"/*) ;; *) echo "Use a private project HDD .tmp"; exit 2;; esac
case "$binary" in
  "$root"/*/target/debug/deps/subscription_sqlx_pg-*|"$root"/*/target/debug/deps/session_sqlx_pg-*|"$root"/*/target/debug/deps/account_sqlx_pg-*) http_fixture=0;;
  "$root"/*/target/debug/deps/subscription_sqlx_http_pg-*) http_fixture=1;;
  *) echo "Use the isolated SQLx integration executable"; exit 2;;
esac
expected=${VPN_PANEL_TEST_EXPECTED_SHA:?pass the exact full QA SHA}
[[ "$expected" =~ ^[0-9a-f]{40}$ ]]
test "$(git -C "$repo" rev-parse HEAD)" = "$expected"
test -z "$(git -C "$repo" status --porcelain --untracked-files=normal)"
test "$(id -un)" = vpnuser
if pgrep -u vpnuser -x 'cargo|rustc' >/dev/null; then echo 'existing builder; will not overlap'; exit 75; fi
for i in 1 2 3; do
  p=$(awk '/^full /{sub("avg10=","",$2);print $2}' /proc/pressure/io)
  echo "PSI full avg10: $p"
  awk -v p="$p" 'BEGIN{exit !(p<=8)}' || { echo "PSI gate: no fixture started"; exit 75; }
  sleep 0.5
done
mkdir "$lab/sqlx-pg-once"
PGB=/usr/lib/postgresql/18/bin
umask 077
p=$(mktemp -d "$lab/p.XXXXXXXX")
socket="$p"
port=55448
mkdir "$p/home" "$p/tmp"
test ${#socket} -lt 91
cleanup() {
  set +e
  if test -f "$p/data/postmaster.pid"; then
    "$PGB/pg_ctl" -D "$p/data" -m immediate -w -t 7 stop > "$lab/sqlx-pg-stop.log" 2>&1 || return 1
  fi
  test ! -f "$p/server.log" || cp "$p/server.log" "$lab/sqlx-pg-server.log"
  case "$p" in "$lab"/p.*) rm -rf -- "$p";; esac
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
env -i HOME="$p/home" LANG=C PATH=/usr/bin:/bin TMPDIR="$p/tmp" timeout -k 2s 12s nice -n 15 ionice -c 3 "$PGB/initdb" -D "$p/data" -U fixture_owner --auth=trust --encoding=UTF8 --no-locale --nosync > "$lab/sqlx-pg-init.log" 2>&1
env -i HOME="$p/home" LANG=C PATH=/usr/bin:/bin TMPDIR="$p/tmp" "$PGB/pg_ctl" -D "$p/data" -l "$p/server.log" -w -t 8 -o "-c listen_addresses= -c unix_socket_directories=$socket -c port=$port -c shared_buffers=16MB -c max_connections=12 -c fsync=off" start
test -S "$socket/.s.PGSQL.$port"
touch "$socket/.vpn-panel-disposable-fixture"
pg() { env -i HOME="$p/home" LANG=C PATH=/usr/bin:/bin "$PGB/psql" -X -w -q -v ON_ERROR_STOP=1 -h "$socket" -p "$port" -U fixture_owner -d postgres "$@"; }
test "$(pg -Atc 'show listen_addresses')" = ""
if test "$http_fixture" -eq 1; then
  pkg=$(realpath "${VPN_PANEL_TEST_PACKAGE:?pass package.json of existing Node dependencies}")
  pg -f "$fixtures/seed.sql" > "$lab/sqlx-pg-fastify-seed.log" 2>&1
  env -i HOME="$p/home" LANG=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/bin timeout -k 1s 14s node "$fixtures/plain_http_fastify.mjs" "$lab" "$socket" "$port" "$repo" "$pkg" > "$lab/sqlx-pg-fastify-test.log" 2>&1 || { cat "$lab/sqlx-pg-fastify-test.log"; exit 1; }
  cat "$lab/sqlx-pg-fastify-test.log"
fi
pg -f "$fixtures/seed.sql" > "$lab/sqlx-pg-seed.log" 2>&1
env -i HOME="$p/home" LANG=C.UTF-8 PATH=/usr/bin:/bin VPN_PANEL_SQLX_TEST_LAB="$lab" VPN_PANEL_SQLX_TEST_SOCKET="$socket" VPN_PANEL_SQLX_TEST_PORT="$port" timeout -k 1s 14s "$binary" --ignored --nocapture > "$lab/sqlx-pg-test.log" 2>&1 || { cat "$lab/sqlx-pg-test.log"; exit 1; }
cat "$lab/sqlx-pg-test.log"
cleanup
trap - EXIT
