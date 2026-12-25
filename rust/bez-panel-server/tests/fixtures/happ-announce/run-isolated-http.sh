#!/usr/bin/env bash
# Run only the Happ HTTP acceptance test on a fresh isolated Unix socket.
set -euo pipefail
umask 077
test "$(id -u)" -ne 0
test "$#" -eq 1
binary=$(realpath "$1")
case "$(basename "$binary")" in subscription_sqlx_http_pg-*) ;; *) exit 2;; esac
test -x "$binary"
pg=/usr/lib/postgresql/18/bin
base=$(cd "$(dirname "$0")" && pwd -P)
root=$(mktemp -d /tmp/bezvpn-happ-http.XXXXXX)
mkdir "$root/socket" "$root/home"
run() { env -i HOME="$root/home" LANG=C PATH=/usr/bin:/bin "$@"; }
cleanup() (
  set +e
  if test -f "$root/data/postmaster.pid"; then
    run "$pg/pg_ctl" -D "$root/data" -m fast -w -t 8 stop >/dev/null 2>&1 || return 1
  fi
  case "$root" in /tmp/bezvpn-happ-http.*) rm -rf -- "$root";; esac
)
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
run timeout -k 2s 20s nice -n 10 "$pg/initdb" -D "$root/data" -U fixture_owner \
  --auth-local=trust --auth-host=reject --encoding=UTF8 --no-locale --nosync > "$root/init.log"
cat >> "$root/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$root/socket'
port = 55448
max_connections = 6
shared_buffers = '16MB'
fsync = off
CONF
run "$pg/pg_ctl" -D "$root/data" -w -t 10 -l "$root/server.log" start >&2
test -S "$root/socket/.s.PGSQL.55448"
run timeout 5s "$pg/psql" -X -w -q -v ON_ERROR_STOP=1 \
  -h "$root/socket" -p 55448 -U fixture_owner -d postgres -f "$base/../../disposable_pg/seed.sql"
touch "$root/.bezvpn-happ-http-fixture"
run env VPN_PANEL_HAPP_HTTP_LAB="$root" timeout -k 2s 20s "$binary" \
  --ignored --exact authoritative::authoritative_happ_metadata_matches_legacy_header_on_http
cleanup
trap - EXIT
