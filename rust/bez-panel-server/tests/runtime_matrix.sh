#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked --features subscription-pg-sqlx --bin bez-panel-server -j2
binary=$(realpath "${CARGO_TARGET_DIR:-target}/debug/bez-panel-server")
blocked=$(mktemp -d)
trap 'rm -rf "$blocked"' EXIT
for cmd in node nodejs npx npm tsx; do ln -s /bin/false "$blocked/$cmd"; done
for test in tests/*_http.py; do
    # Concurrent pg_virtualenv runs otherwise share the first unused cluster port.
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    echo "$test"
    env -i PATH="$blocked:/usr/bin:/bin" HOME="$HOME" USER="$(id -un)" PGPORT="$port" \
        pg_virtualenv -v 18 python3 -B "$test" "$binary"
done
PATH="$blocked:$PATH" bash tests/router-desync-http.sh
