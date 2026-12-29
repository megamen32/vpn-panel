#!/usr/bin/env bash
# Run with PostgreSQL tools on PATH and the SQLx-enabled binary as argument.
set -euo pipefail
binary=$(realpath "${1:?panel binary}")
root=$(mktemp -d)
pid=
stop_panel() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
        pid=
    fi
}
cleanup() {
    stop_panel
    if [[ -f $root/data/postmaster.pid ]]; then
        pg_ctl -D "$root/data" -m immediate -w stop >/dev/null || return 1
    fi
    rm -rf "$root"
}
trap cleanup EXIT
export LC_ALL=C
initdb -U fixture -D "$root/data" -A trust --no-sync >/dev/null
pg_ctl -D "$root/data" -l "$root/log" -o "-h '' -k '$root' -p 55439" -w start >/dev/null
sql() {
    env -i PATH="$PATH" psql -XAtq -v ON_ERROR_STOP=1 -h "$root" -p 55439 -U fixture -d postgres -c "$1"
}
start() {
    : >"$root/address"
    env -i BEZ_PANEL_DATABASE_URL="postgres://fixture@localhost:55439/postgres?host=${root//\//%2F}" \
        "$@" "$binary" "$root" 0 https://panel.invalid >"$root/address" 2>"$root/errors" &
    pid=$!
    for _ in {1..600}; do
        if [[ -s $root/address ]]; then return; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep .1
    done
    cat "$root/errors" >&2
    return 1
}
login() {
    local status
    status=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 30 \
        -d 'login=owner&password=fixture' "http://$(cat "$root/address")/api/admin/login")
    [[ $status == 302 ]]
}
start
[[ $(sql "select count(*) from accounts") == 0 ]]
stop_panel
start VPN_PANEL_ADMIN_LOGIN=owner VPN_PANEL_ADMIN_PASSWORD= VPN_PANEL_PASSWORD=fixture
original=$(sql "select password_hash from accounts where login='owner' and role='admin'")
[[ -n $original ]]
login
stop_panel
sql "select 1 from bez_invites, vpn_test_runs, vpn_test_events limit 0;
     alter table happ_hwids drop column app_version;
     drop table vpn_test_runs; create table vpn_test_runs (broken int)"
start VPN_PANEL_ADMIN_PASSWORD=replacement
grep -q 'telemetry tables are not ready' "$root/errors"
[[ $(sql "select password_hash from accounts") == "$original" ]]
sql "select app_version from happ_hwids limit 0; update accounts set endpoint_scope='working'"
[[ $(sql 'select count(*) from endpoint_scope_events') == 1 ]]
login
echo 'Startup, restart, upgrade, audit, degraded telemetry and admin login passed'
