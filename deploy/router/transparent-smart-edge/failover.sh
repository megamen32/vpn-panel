#!/bin/sh
# Router-owned, single-writer failover for the Smart Edge product paths only.
# Table 100 belongs to the independent Telegram lane and is never mutated here.
set -eu

state_dir=${SMART_EDGE_FAILOVER_STATE_DIR:-/var/run/vpn-panel-smart-edge-failover}
pool_helper=${SMART_DNS_POOL_HELPER:-/usr/lib/vpn-panel-smart-dns-pool.sh}
if [ ! -r "$pool_helper" ]; then pool_helper="$(dirname "$0")/../dhcp/smart-dns-pool.sh"; fi
[ -r "$pool_helper" ] || { echo 'SmartDNS pool contract is missing' >&2; exit 1; }
. "$pool_helper"
phase_file="$state_dir/status"
backup_root=${SMART_EDGE_FAILOVER_BACKUP_ROOT:-/root/vpn-panel-smart-edge-failover}
config_dir=${SMART_EDGE_FAILOVER_CONFIG_DIR:-/etc/config}
initd_dir=${SMART_EDGE_FAILOVER_INITD_DIR:-/etc/init.d}
probe_command=${SMART_EDGE_FAILOVER_PROBE_COMMAND:-}
planner_helper=${BEZ_PLAN_ADAPTER:-/usr/lib/vpn-panel/plan-adapter.sh}
if [ ! -r "$planner_helper" ]; then planner_helper="$(dirname "$0")/../../shared/bez-plan-adapter.sh"; fi
# Number of egress probes per gateway per cycle. A single probe is too noisy
# to move the LAN gateway; see usable().
egress_probe_series=${SMART_EDGE_FAILOVER_EGRESS_PROBE_SERIES:-3}
mode=--once
dry_run=0
verify_candidate_tls=0
target=
restore_dir=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) dry_run=1 ;;
        --verify-candidate-tls) verify_candidate_tls=1 ;;
        --once|--watch|--status) mode=$1 ;;
        --force) mode=--force; shift; target=${1:-} ;;
        --restore) mode=--restore; shift; restore_dir=${1:-} ;;
        *) echo "Usage: $0 [--once|--watch|--status|--force primary|backup|--restore SNAPSHOT] [--dry-run] [--verify-candidate-tls with --force]" >&2; exit 2 ;;
    esac
    shift
done
[ "$mode" != --force ] || { [ "$target" = primary ] || [ "$target" = backup ]; } || exit 2
[ "$mode" != --restore ] || [ -n "$restore_dir" ] || exit 2
[ "$verify_candidate_tls" = 0 ] || [ "$mode" = --force ] || {
    echo '--verify-candidate-tls requires --force' >&2
    exit 2
}

log() { printf '%s Smart Edge: %s\n' "$(date -Iseconds)" "$*"; }
save_phase() {
    [ "$dry_run" = 0 ] || return 0
    printf '%s %s\n' "$1" "$2" >"$phase_file.new" && mv "$phase_file.new" "$phase_file"
}
write_decision() {
    receipt=$1; from=$2; to=$3; reason=$4
    {
        printf 'at=%s\n' "$(date -Iseconds)"
        printf 'from=%s\n' "$from"
        printf 'to=%s\n' "$to"
        printf 'reason=%s\n' "$reason"
        printf 'primary_local=%s\n' "${primary_local:-unknown}"
        printf 'backup_local=%s\n' "${backup_local:-unknown}"
        printf 'primary_egress=%s\n' "${primary_egress:-unknown}"
        printf 'backup_egress=%s\n' "${backup_egress:-unknown}"
        printf 'failures=%s\n' "${failures:-0}"
        printf 'recoveries=%s\n' "${recoveries:-0}"
    } >"$receipt/decision"
}
uci_get() { uci -q get "$1"; }

select_target() {
    case "$1" in
        primary) selected_ip=10.77.0.12; selected_dns=10.77.0.12; dns_port=53; edge_port=443; lan_prefix=3; wan_prefix=13 ;;
        backup) selected_ip=10.77.0.40; selected_dns=10.77.0.40#2053; dns_port=2053; edge_port=2443; lan_prefix=23; wan_prefix=63 ;;
        *) return 1 ;;
    esac
}

# BusyBox on the router has no timeout applet and nc has no -z/-w. Terminate
# only the specific probe process we started; never kill a process by name.
bounded() {
    limit=$1; shift
    "$@" &
    probe_pid=$!
    (sleep "$limit"; kill "$probe_pid" 2>/dev/null || :) >/dev/null 2>&1 &
    timer_pid=$!
    result=0
    wait "$probe_pid" || result=$?
    kill "$timer_pid" 2>/dev/null || :
    wait "$timer_pid" 2>/dev/null || :
    return "$result"
}

healthy() (
    select_target "$1"
    # Executable injection is for isolated command-mock tests, never a forced
    # health flag. The installed service uses the real probes below.
    if [ -n "$probe_command" ]; then
        [ -x "$probe_command" ] && "$probe_command" "$1"
        exit $?
    fi
    answer=$(bounded 4 nslookup -type=A example.com "$selected_ip:$dns_port" 2>/dev/null || :)
    # BusyBox prints the resolver's own Address even when resolution fails.
    # Require an IPv4 answer after example.com's Name, never that server line.
    printf '%s\n' "$answer" | awk '
        /NXDOMAIN|SERVFAIL|REFUSED/ { bad = 1 }
        /^Name:[[:space:]]*example[.]com[.]?([[:space:]]|$)/ { answer = 1; next }
        answer && /^Address([[:space:]][0-9]+)?:[[:space:]]*/ {
            value = $0
            sub(/^Address([[:space:]][0-9]+)?:[[:space:]]*/, "", value)
            sub(/[[:space:]].*$/, "", value)
            count = split(value, octets, ".")
            valid = count == 4
            for (i = 1; i <= count; i++) {
                if (octets[i] !~ /^[0-9]+$/ || octets[i] > 255) valid = 0
            }
            if (valid) found = 1
        }
        END { exit !(found && !bad) }
    ' || exit 1
    # Foreign egress is shared; test the local listener independently.
    bounded 4 nc "$selected_ip" "$edge_port" </dev/null >/dev/null 2>&1
)

# Compare actual egress only when both local stacks answer. When the same
# foreign transport fails on both, keep the current gateway and leave foreign
# route recovery to the per-edge regional selector.
#
# One egress probe is not enough evidence to move the LAN gateway. The Smart
# Edge tunnels of both gateways terminate on a shared foreign exit, so a probe
# can lose its connection while the gateway itself is fine. Measured 2026-11-09
# on the live router, consecutive egress probes failed in 11 of 40 runs for the
# standby and 1 of 20 for the primary. Acting on a single sample made the
# controller switch the gateway back and forth every few minutes.
#
# A gateway therefore has to fail every probe of a consecutive series before it
# counts as unhealthy, and a gateway that failed one probe but passed another
# one in the same series is healthy - a lost connection is not a dead exit.
usable() (
    select_target "$1"
    series_ok=0
    attempt=1
    while [ "$attempt" -le "$egress_probe_series" ]; do
        if [ -n "$probe_command" ]; then
            "$probe_command" "$1" egress && series_ok=$((series_ok + 1))
        else
            code=$(curl --noproxy '*' --silent --show-error --output /dev/null --write-out '%{http_code}' \
                --connect-timeout 2 --max-time 6 \
                --connect-to "discord.com:443:$selected_ip:$edge_port" \
                https://discord.com/api/v10/gateway 2>/dev/null) || code=''
            case "$code" in
                [1-5][0-9][0-9]) series_ok=$((series_ok + 1)) ;;
            esac
        fi
        attempt=$((attempt + 1))
        # Leave the shared foreign exit a moment between probes, so the
        # series does not pile up connections on the same tunnel.
        if [ "$attempt" -le "$egress_probe_series" ] && [ -z "$probe_command" ]; then sleep 1; fi
    done
    # A gateway that answered at least once in the series is healthy.
    [ "$series_ok" -ge 1 ] && exit 0
    exit 1
)

current_target() {
    case "$(uci_get firewall.vpn_panel_transparent_https.dest_ip)" in
        10.77.0.12) echo primary ;;
        10.77.0.40) echo backup ;;
        *) log 'Неизвестный адрес активного шлюза; маршрутизация сохранена.' >&2; return 1 ;;
    esac
}

# The allowlist is deliberately explicit: no general public 80/443 forwarding,
# src_dip aliases, rule names, client ports, marks or ipsets are changed.
each_mapping() {
    callback=$1
    for section in vpn_panel_transparent_https vpn_panel_transparent_https_return vpn_panel_public_smart_edge_https; do
        "$callback" "$section" "$edge_port" || return 1
    done
    for pair in world:125 fi:126 us:127 de:128 ru:130; do
        region=${pair%:*}; suffix=${pair#*:}
        "$callback" "vpn_panel_haos_${region}_proxy" "$lan_prefix$suffix" || return 1
        "$callback" "vpn_panel_haos_${region}_proxy_return" "$lan_prefix$suffix" || return 1
        "$callback" "vpn_panel_public_${region}_proxy" "$wan_prefix$suffix" || return 1
    done
}

check_section() {
    [ "$(uci_get "firewall.$1")" = redirect ] || { log "Отсутствует существующее правило $1; изменения отменены." >&2; return 1; }
}
stage_mapping() {
    uci set "firewall.$1.dest_ip=$selected_ip" && uci set "firewall.$1.dest_port=$2"
}
check_mapping() {
    [ "$(uci_get "firewall.$1.dest_ip")" = "$selected_ip" ] && [ "$(uci_get "firewall.$1.dest_port")" = "$2" ]
}

snapshot() {
    destination=$1
    mkdir -p "$destination" || return 1
    chmod 700 "$destination" || return 1
    cp -p "$config_dir/firewall" "$destination/firewall" || return 1
    cp -p "$config_dir/dhcp" "$destination/dhcp" || return 1
    current_target >"$destination/target" || return 1
}

restore_snapshot() {
    receipt=$1
    [ -s "$receipt/firewall" ] && [ -s "$receipt/dhcp" ] || return 1
    uci -q revert firewall || return 1
    cp -p "$receipt/firewall" "$config_dir/firewall" || return 1
    fw4 check >/dev/null 2>&1 || return 1
    fw4 reload >/dev/null 2>&1 || return 1
    cmp -s "$receipt/firewall" "$config_dir/firewall"
}

readback() {
    each_mapping check_mapping || return 1
    smart_dns_pool_check || return 1
    nft list table inet fw4 | grep -F "$selected_ip:$edge_port" >/dev/null || return 1
}

# Optional operator canary. Start a new TLS connection directly to the
# selected endpoint, preserving URL/SNI. No DNS answer, curlrc setting, or
# HTTP reply from the previous endpoint is evidence for this candidate.
candidate_tls_witness() (
    [ "$verify_candidate_tls" = 1 ] || exit 0
    evidence=$(curl --disable --noproxy '*' --proto '=https' --silent --show-error \
        --output /dev/null --write-out '%{http_code} %{remote_ip} %{remote_port} %{ssl_verify_result}' \
        --connect-timeout 2 --max-time 6 \
        --connect-to "discord.com:443:$selected_ip:$edge_port" \
        https://discord.com/api/v10/gateway 2>/dev/null) || evidence=''
    case "$evidence" in
        [1-5][0-9][0-9]" $selected_ip $edge_port 0")
            log "candidate TLS witness verified: $selected_ip:$edge_port"
            exit 0 ;;
    esac
    log "candidate TLS witness failed: $selected_ip:$edge_port" >&2
    exit 1
)

switch_target() {
    requested=$1; reason=$2
    select_target "$requested"
    each_mapping check_section || return 1
    [ -z "$(uci -q changes firewall)$(uci -q changes dhcp)" ] || { log 'Есть несохранённые изменения UCI; переключение отложено.' >&2; return 1; }
    if [ "$dry_run" = 1 ]; then
        candidate_tls_witness || return 1
        log "Проверка без изменений: переключение на $requested ($selected_dns, TLS $selected_ip:$edge_port), причина=$reason."
        return 0
    fi
    save_phase "$active" switching
    receipt="$backup_root/transactions/$(date -u +%Y%m%dT%H%M%SZ).$$"
    snapshot "$receipt" || return 1
    write_decision "$receipt" "$active" "$requested" "$reason"
    if [ ! -d "$backup_root/initial" ]; then
        snapshot "$backup_root/initial" || return 1
    fi
    trap 'restore_snapshot "$receipt" || log "Ошибка восстановления: $receipt"; exit 1' HUP INT TERM
    if each_mapping stage_mapping &&
        fw4 check >/dev/null 2>&1 &&
        uci commit firewall &&
        fw4 reload >/dev/null 2>&1 &&
        readback &&
        candidate_tls_witness; then
        trap - HUP INT TERM
        printf '%s\n' committed >"$receipt/outcome"
        save_phase "$requested" checking
        log "Маршруты Smart Edge переключены на $requested ($selected_ip), причина=$reason. Снимок: $receipt"
        return 0
    fi
    trap - HUP INT TERM
    if restore_snapshot "$receipt"; then
        printf '%s\n' rolled-back >"$receipt/outcome"
        save_phase "$active" checking
        log "Переключение не прошло проверку; прежние маршруты восстановлены: $receipt" >&2
    else
        printf '%s\n' rollback-failed >"$receipt/outcome"
        log "Не удалось восстановить маршруты; требуется оператор. Снимок: $receipt" >&2
    fi
    return 1
}

save_state() {
    [ "$dry_run" = 0 ] || return 0
    printf '%s %s %s\n' "$active" "$failures" "$recoveries" >"$state_dir/state.new"
    mv "$state_dir/state.new" "$state_dir/state"
}

json_verdict() {
    case "$1" in 1) printf true ;; 0) printf false ;; *) printf null ;; esac
}

planner_metric() {
    case "$1" in failures|recoveries) ;; *) return 1 ;; esac
    if command -v jq >/dev/null 2>&1; then
        printf '%s' "$BEZ_PLAN_RESPONSE" | jq -er ".state.$1"
    else
        printf '%s' "$BEZ_PLAN_RESPONSE" | "${BEZ_JSON_FILTER_BIN:-jsonfilter}" -e "@.state.$1"
    fi
}

cycle() {
    active=$(current_target) || return 1
    save_phase "$active" checking
    [ -r "$planner_helper" ] || { log 'Shared planner adapter is unavailable; routing preserved.' >&2; return 1; }
    . "$planner_helper"
    opaque_state=$(bez_plan_state "$state_dir/planner.json") || return 1
    primary_local=0; backup_local=0
    healthy primary && primary_local=1
    primary_local_at="$(date +%s)000"
    healthy backup && backup_local=1
    backup_local_at="$(date +%s)000"
    primary_egress=unknown; backup_egress=unknown
    primary_egress_at=null; backup_egress_at=null
    if [ "$primary_local:$backup_local" = 1:1 ]; then
        primary_egress=0; backup_egress=0
        usable primary && primary_egress=1
        primary_egress_at="$(date +%s)000"
        usable backup && backup_egress=1
        backup_egress_at="$(date +%s)000"
    fi
    select_target "$active"
    configuration_ok=false
    readback && configuration_ok=true
    now_ms="$(date +%s)000"
    manual_target=null
    if [ "$mode" = --force ]; then
        manual_target="\"$target\""
    fi
    request=$(printf '{"family":"dual_edge","schema_version":1,"now_ms":%s,"context":"smart-edge:10.77.0.12:10.77.0.40:v1","current":"%s","primary":{"local":{"ok":%s,"checked_at_ms":%s},"egress":{"ok":%s,"checked_at_ms":%s}},"backup":{"local":{"ok":%s,"checked_at_ms":%s},"egress":{"ok":%s,"checked_at_ms":%s}},"configuration":{"ok":%s,"checked_at_ms":%s},"manual_target":%s,"state":%s}' \
        "$now_ms" "$active" "$(json_verdict "$primary_local")" "$primary_local_at" \
        "$(json_verdict "$primary_egress")" "$primary_egress_at" \
        "$(json_verdict "$backup_local")" "$backup_local_at" \
        "$(json_verdict "$backup_egress")" "$backup_egress_at" \
        "$configuration_ok" "$now_ms" "$manual_target" "$opaque_state")
    planner_state="$state_dir/planner.json"
    if [ "$dry_run" = 1 ]; then planner_state=$(mktemp "${TMPDIR:-/tmp}/smart-edge-plan.XXXXXX") || return 1; fi
    planned=0
    bez_plan_call dual_edge "$request" "$planner_state" && planned=1
    if [ "$dry_run" = 1 ]; then rm -f "$planner_state"; fi
    [ "$planned" = 1 ] || { log 'Shared planner failed; routing preserved.' >&2; return 1; }
    # Compatibility status only; all thresholds and transitions live in Rust.
    failures=$(planner_metric failures) || failures=0
    recoveries=$(planner_metric recoveries) || recoveries=0
    case "$failures:$recoveries" in *[!0-9:]*|:*) failures=0; recoveries=0 ;; esac
    case "$BEZ_PLAN_ACTION" in
        hold) ;;
        reject) log "Requested gateway is not verified; routing preserved ($BEZ_PLAN_REASON)." >&2; return 1 ;;
        switch|repair)
            case "$BEZ_PLAN_TARGET" in primary|backup) ;; *) return 1 ;; esac
            [ "$BEZ_PLAN_ACTION" != repair ] || [ "$BEZ_PLAN_TARGET" = "$active" ] || return 1
            [ "$(current_target)" = "$active" ] || { log 'Gateway changed during observations; routing preserved.' >&2; return 1; }
            switch_target "$BEZ_PLAN_TARGET" "$BEZ_PLAN_REASON" || return 1
            active=$BEZ_PLAN_TARGET
            ;;
        *) log 'Unexpected planner intent; routing preserved.' >&2; return 1 ;;
    esac
    if [ "$BEZ_PLAN_ACTION" = hold ] && [ "$primary_local:$backup_local" = 0:0 ]; then
        log 'Оба шлюза не прошли DNS/TLS проверку; текущие маршруты сохранены.'
    fi
    save_state
    save_phase "$active" idle
}

if [ "$mode" = --status ]; then
    if [ -f "$state_dir/lock" ]; then
        exec 9<"$state_dir/lock"
        if ! flock -s -n 9; then
            last_active=unknown; phase=checking
            if [ -s "$phase_file" ]; then read -r last_active phase <"$phase_file"; fi
            case "$phase" in
                switching) printf 'active=transition\nphase=switching\nlast_active=%s\n' "$last_active" ;;
                *) printf 'active=%s\nphase=checking\n' "$last_active" ;;
            esac
            exit 0
        fi
    fi
    printf 'active=%s\nphase=idle\ndns=%s\n' "$(current_target)" "$(uci_get 'dhcp.@dnsmasq[0].server')"
    ip -4 route show table 100
    [ ! -f "$state_dir/state" ] || cat "$state_dir/state"
    exit 0
fi
if [ "$dry_run" = 0 ]; then
    umask 077
    mkdir -p "$state_dir"
    exec 9>"$state_dir/lock"
    if [ "$mode" != --watch ]; then
        flock -n 9 || { log 'Контроллер сейчас проверяет маршруты; повторите команду после завершения цикла.' >&2; exit 1; }
    fi
fi
if [ "$mode" = --restore ]; then
    if [ "$dry_run" = 1 ]; then log "Проверка без изменений: восстановление $restore_dir"; exit 0; fi
    [ -z "$(uci -q changes firewall)$(uci -q changes dhcp)" ] || exit 1
    restore_snapshot "$restore_dir" || exit 1
    active=$(current_target); failures=0; recoveries=0; save_state
    log "Восстановлен снимок $restore_dir"
    exit 0
fi
if [ "$mode" = --watch ]; then
    while :; do
        if [ "$dry_run" = 1 ]; then
            cycle || log 'Цикл проверки не завершён; повтор через 10 секунд.' >&2
        elif flock -n 9; then
            cycle || log 'Цикл проверки не завершён; повтор через 10 секунд.' >&2
            # Public ingress shares this writer/lock only after an explicit cutover.
            if [ -f /etc/vpn-panel-public-ingress/enabled ] && [ -x /usr/sbin/public-ingress-failover ]; then
                /usr/sbin/public-ingress-failover --once || log 'Публичный вход: проверка отложена.' >&2
            fi
            flock -u 9
        fi
        sleep 10
    done
else
    cycle
fi
