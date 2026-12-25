#!/bin/sh
# Run only the already-built telemetry integration executable in an approved
# disposable socket-only PostgreSQL lab. Does not create or start a database.
set -eu
[ "$#" -eq 3 ] || { echo 'usage: telemetry_migration_pg_runner.sh TEST_BINARY FIXTURE_SOCKET_DIR FIXTURE_PORT' >&2; exit 2; }
binary=$1
socket=$2
port=$3
case "$binary" in /*/telemetry_migration_pg-*) ;; *) exit 2;; esac
[ -f "$binary" ] && [ -x "$binary" ] && [ ! -L "$binary" ] || exit 2
case "$socket" in /tmp/bezvpn-telemetry-ddl-*|/private/tmp/bezvpn-telemetry-ddl-*) ;; *) exit 2;; esac
case "$port" in ''|*[!0-9]*) exit 2;; esac
# No inherited PG*, configuration, credentials, or user home. The executable
# independently verifies names, owner, mode, marker, socket and no TCP listener.
exec /usr/bin/env -i HOME="$socket" PATH=/usr/bin:/bin LANG=C \
  BEZVPN_TELEMETRY_DDL_TEST_SOCKET="$socket" BEZVPN_TELEMETRY_DDL_TEST_PORT="$port" \
  "$binary" --ignored --nocapture fresh_old_repeat_and_rollback
