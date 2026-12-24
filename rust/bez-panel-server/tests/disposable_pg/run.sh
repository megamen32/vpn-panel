#!/usr/bin/env bash
set -euo pipefail
l=$(realpath "${1:?pass an existing private HDD .tmp directory for fixture logs}")
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
fixtures="$repo/rust/bez-panel-server/tests/disposable_pg"
case "$l" in /mnt/seagate-exos-6tb/gptadmin-mcp-qa-20261209/.tmp/*) ;; *) echo "Use an isolated HDD project .tmp directory"; exit 2;; esac
pkg=$(realpath "${VPN_PANEL_TEST_PACKAGE:?pass the package.json of existing Node dependencies}")
test "$(id -un)" = vpnuser
expected=${VPN_PANEL_TEST_EXPECTED_SHA:-}
if [[ ! "$expected" =~ ^[0-9a-f]{40}$ ]]; then
  echo "VPN_PANEL_TEST_EXPECTED_SHA must be a full lowercase Git SHA" >&2
  exit 2
fi
if test "$(git -C "$repo" rev-parse HEAD)" != "$expected"; then
  echo "Fixture checkout HEAD does not match VPN_PANEL_TEST_EXPECTED_SHA" >&2
  exit 2
fi
if test -n "$(git -C "$repo" status --porcelain --untracked-files=normal)"; then
  echo "Disposable fixture requires a clean checkout" >&2
  exit 2
fi
if pgrep -u vpnuser -x 'cargo|rustc' >/dev/null; then echo 'existing builder; will not overlap'; exit 75; fi
for i in 1 2 3; do
  p=$(awk '/^full /{sub("avg10=","",$2);print $2}' /proc/pressure/io)
  echo "PSI full avg10: $p"
  awk -v p="$p" 'BEGIN{exit !(p<=8)}' || { echo "PSI gate: no fixture started"; exit 75; }
  sleep 0.5
done
mkdir "$l/pg-exec-once"
PGB=/usr/lib/postgresql/18/bin
umask 077
p=$(mktemp -d "$l/p.XXXXXXXX")
sock="$p"
port=55447
mkdir "$p/home" "$p/tmp"
test ${#sock} -lt 91
started=0
cleanup() {
  set +e
  if test "$started" -eq 1 && test -f "$p/data/postmaster.pid"; then
    "$PGB/pg_ctl" -D "$p/data" -m immediate -w -t 7 stop > "$l/pg-stop.log" 2>&1 || return 1
  fi
  test ! -f "$p/server.log" || cp "$p/server.log" "$l/pg-server.log"
  case "$p" in "$l"/p.*) rm -rf -- "$p";; esac
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
export HOME=/home/vpnuser PATH="/home/vpnuser/.cargo/bin:$PATH" TMPDIR="$p/tmp"
timeout -k 1s 7s nice -n 15 ionice -c 3 rustc +1.82.0 --edition 2021 "$fixtures/rust_gate.rs" -o "$p/pg-rust" > "$l/pg-rust-build.log" 2>&1 || { cat "$l/pg-rust-build.log"; exit 1; }
env -i HOME="$p/home" LANG=C PATH=/usr/bin:/bin TMPDIR="$p/tmp" timeout -k 2s 12s nice -n 15 ionice -c 3 "$PGB/initdb" -D "$p/data" -U fixture_owner --auth=trust --encoding=UTF8 --no-locale --nosync > "$l/pg-init.log" 2>&1
started=1
env -i HOME="$p/home" LANG=C PATH=/usr/bin:/bin TMPDIR="$p/tmp" "$PGB/pg_ctl" -D "$p/data" -l "$p/server.log" -w -t 8 -o "-c listen_addresses= -c unix_socket_directories=$sock -c port=$port -c shared_buffers=16MB -c max_connections=12 -c fsync=off" start
test -S "$sock/.s.PGSQL.$port"
pg() { env -i HOME="$p/home" LANG=C PATH=/usr/bin:/bin "$PGB/psql" -X -w -q -v ON_ERROR_STOP=1 -h "$sock" -p "$port" -U fixture_owner -d postgres "$@"; }
test "$(pg -Atc 'show listen_addresses')" = ""
pg -f "$fixtures/seed.sql" > "$l/pg-seed-first.log" 2>&1
env -i HOME="$p/home" LANG=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/bin timeout -k 1s 10s node "$fixtures/fastify_gate.mjs" "$l" "$sock" "$port" "$repo" "$pkg" | tee "$l/pg-fastify.log"
pg -f "$fixtures/seed.sql" > "$l/pg-seed-second.log" 2>&1
env -i HOME="$p/home" LANG=C.UTF-8 PATH=/usr/bin:/bin timeout -k 1s 12s "$p/pg-rust" "$l" "$sock" "$port" | tee "$l/pg-rust.log"
cleanup
trap - EXIT
