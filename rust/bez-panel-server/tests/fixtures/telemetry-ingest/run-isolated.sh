#!/bin/sh
set -eu
binary=$(realpath "$1")
test -x "$binary"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
pgbin=${BEZVPN_TELEMETRY_PGBIN:-/usr/lib/postgresql/18/bin}
root=$(mktemp -d /tmp/bezvpn-telemetry-pg.XXXXXX)
chmod 700 "$root"
touch "$root/.bezvpn-disposable-telemetry-pg"
mkdir "$root/s"
cleanup() {
  "$pgbin/pg_ctl" -D "$root/db" -m fast -w stop >/dev/null 2>&1 || true
  if [ -f "$root/.bezvpn-disposable-telemetry-pg" ] && [ ! -f "$root/db/postmaster.pid" ]; then rm -rf -- "$root"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$pgbin/initdb" -D "$root/db" -A trust --no-locale >/dev/null
"$pgbin/pg_ctl" -D "$root/db" -l "$root/pg.log" -o "-c listen_addresses='' -c unix_socket_directories='$root/s' -c unix_socket_permissions=0700 -p 55453" -w start >/dev/null
"$pgbin/createdb" -h "$root/s" -p 55453 telemetry_fixture
"$pgbin/psql" -X -v ON_ERROR_STOP=1 -h "$root/s" -p 55453 -d telemetry_fixture -f "$here/seed.sql" >/dev/null
BEZVPN_TELEMETRY_FIXTURE_ROOT="$root" timeout -k 2s 20s "$binary" --ignored --test-threads=1
