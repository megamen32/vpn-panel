#!/bin/bash
# GitHub panel job only: create a fresh, private disposable PostgreSQL instance.
# No production database URL, credential lookup, or existing service access.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true || { echo 'Run only in the approved GitHub panel job' >&2; exit 2; }
pgbin=${1:?pass PostgreSQL bin directory installed by panel job}
binary=${2:?pass exact compiled telemetry integration test executable}
case "$pgbin" in /usr/lib/postgresql/*/bin) ;; *) exit 2;; esac
case "$binary" in /*/telemetry_migration_pg-*) ;; *) exit 2;; esac
test -x "$pgbin/initdb" && test -x "$pgbin/pg_ctl"
test -f "$binary" && test -x "$binary" && test ! -L "$binary"
base=$(cd -- "$(dirname -- "$0")/.." && pwd)
umask 077
lab=$(mktemp -d /tmp/bezvpn-telemetry-ddl-XXXXXXXX)
case "$lab" in /tmp/bezvpn-telemetry-ddl-*) ;; *) exit 2;; esac
port=55449
cleanup() {
  result=$?
  trap - EXIT
  if test -f "$lab/data/postmaster.pid"; then
    if ! env -i HOME="$lab/home" PATH=/usr/bin:/bin LANG=C "$pgbin/pg_ctl" -D "$lab/data" -m immediate -w -t 10 stop; then
      echo 'Disposable PostgreSQL stop failed; preserving its fixture directory' >&2
      exit 1
    fi
  fi
  case "$lab" in /tmp/bezvpn-telemetry-ddl-*) rm -rf -- "$lab";; esac
  exit "$result"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
mkdir "$lab/home" "$lab/tmp"
env -i HOME="$lab/home" PATH=/usr/bin:/bin LANG=C TMPDIR="$lab/tmp" \
  "$pgbin/initdb" -D "$lab/data" -U fixture_owner --auth=trust --encoding=UTF8 --no-locale --nosync
env -i HOME="$lab/home" PATH=/usr/bin:/bin LANG=C TMPDIR="$lab/tmp" \
  "$pgbin/pg_ctl" -D "$lab/data" -l "$lab/server.log" -w -t 10 \
    -o "-c listen_addresses= -c unix_socket_directories=$lab -c port=$port -c shared_buffers=16MB -c max_connections=12 -c fsync=off" start
test -S "$lab/.s.PGSQL.$port"
touch "$lab/.vpn-panel-disposable-fixture"
sh "$base/telemetry_migration_pg_runner.sh" "$binary" "$lab" "$port"
