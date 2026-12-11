#!/usr/bin/env bash
# End-to-end watchdog for the Telegram transparent lane, run on server-100.
# It probes Telegram DC IPs through the real LAN path (router mark -> HAOS
# TPROXY -> sing-box), the path the router-side telegram-transparent-lane
# watchdog cannot see: it only checks HAOS :12555 reachability, which stays
# green when the HAOS-side nft policy is missing (2026-09-06 incident).
# Recovery action is the proven one: restart the Smart Edge addon container.
# The addon-internal policy watchdog (0.1.9+) repairs a missing nft table on
# its own; this LAN-side watchdog is the outer safety net for everything the
# inner loop cannot fix.
set -euo pipefail

probe_timeout="${TELEGRAM_LANE_PROBE_TIMEOUT:-5}"
# Generated default probe targets: scripts/render-telegram-lan-policy.py
probe_ips="${TELEGRAM_LANE_PROBE_IPS:-149.154.167.51 149.154.167.35 194.221.250.50 95.161.64.100}"
router_host="${TELEGRAM_LANE_ROUTER_HOST:-10.77.0.10}"
max_dynamic_dcs="${TELEGRAM_LANE_MAX_DYNAMIC_DCS:-8}"
probe_attempts="${TELEGRAM_LANE_PROBE_ATTEMPTS:-3}"
probe_required_successes="${TELEGRAM_LANE_PROBE_REQUIRED_SUCCESSES:-5}"
failures_before_action="${TELEGRAM_LANE_FAILURES_BEFORE_ACTION:-2}"
cooldown_seconds="${TELEGRAM_LANE_COOLDOWN_SECONDS:-900}"
home_dir="${HOME:-/home/vpnuser}"
state_dir="${TELEGRAM_LANE_STATE_DIR:-$home_dir/.local/state/telegram-lane-self-heal}"
haos_host="${TELEGRAM_LANE_HAOS_HOST:-10.77.0.12}"
haos_ssh_port="${TELEGRAM_LANE_HAOS_SSH_PORT:-2228}"
ssh_command_timeout="${TELEGRAM_LANE_SSH_COMMAND_TIMEOUT:-15}"
restart_command_timeout="${TELEGRAM_LANE_RESTART_COMMAND_TIMEOUT:-30}"
router_command_timeout="${TELEGRAM_LANE_ROUTER_COMMAND_TIMEOUT:-10}"
addon_slug="${TELEGRAM_LANE_ADDON_SLUG:-00000000_bezrabotnyi_transparent_smart_edge}"
addon_container="${TELEGRAM_LANE_ADDON_CONTAINER:-app_$addon_slug}"

dry_run=0
for arg in "$@"; do
    case "$arg" in
        --once) ;;
        --dry-run) dry_run=1 ;;
        *) printf 'usage: telegram-lane-self-heal.sh [--once] [--dry-run]\n' >&2; exit 2 ;;
    esac
done

log() { printf '%s telegram-lane-self-heal: %s\n' "$(date -Is)" "$*"; }

mkdir -p "$state_dir"
exec 9>"$state_dir/lock"
flock -n 9 || exit 0
state_file="$state_dir/consecutive-failures"
last_action_file="$state_dir/last-action"

protocol_helper="${TELEGRAM_MTPROTO_HELPER:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/telegram-mtproto-probe.py}"
protocol_deadline="${TELEGRAM_MTPROTO_DEADLINE_SECONDS:-10}"
protocol_healthy() {
    local rc=0
    timeout 12 python3 "$protocol_helper" --deadline "$protocol_deadline" \
        --output "$state_dir/protocol-status.json" || rc=$?
    case "$rc" in
        0) return 0 ;;
        1) log "protocol-degraded: native MTProto response failed; TCP acceptance alone is insufficient" ;;
        *) log "probe-error: native MTProto monitor failed (exit=$rc)" ;;
    esac
    return 1
}

discover_active_dc_ips() {
    # Follow the DCs actually used by LAN Telegram clients. OpenWrt already
    # routes the full telegram_v4 ipset to HAOS; this only expands health probes.
    #
    # The membership test must not fork per candidate address on the router.
    # The previous `ipset test telegram_v4 "$ip"` inside the read loop forked
    # once per unique conntrack destination - 1798 of them on this router on
    # 2026-11-01 - and the whole pipeline took 41 s. On a 116 MiB OpenWrt box
    # that is a global OOM: the kernel killed haproxy, tcpdump, curl and
    # smart-edge-failover at 23:21:59 MSK, and the fleet-health producer saw
    # load1=31.51 with the CPU at only 11.7%.
    #
    # The router now only performs two plain reads - the `telegram_v4` set and
    # the conntrack destination list - and the prefix match runs here, in one
    # awk pass, on server-100 where memory is not the constraint. `telegram_v4`
    # is a `hash:net` set with 9 CIDR members, so the answer is identical.
    # Measured on the router itself: 7981 forks and 26 s before, 706 forks
    # and 2 s after, with the same Telegram DC addresses selected.
    timeout "$router_command_timeout" ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$router_host" '
        echo "@@SET@@"
        ipset list telegram_v4 2>/dev/null | sed -n "/^Members:/,\$p" | tail -n +2
        echo "@@ADDR@@"
        { conntrack -L 2>/dev/null || cat /proc/net/nf_conntrack 2>/dev/null || cat /proc/net/ip_conntrack 2>/dev/null || true; } |
        grep -oE "dst=([0-9]{1,3}\\.){3}[0-9]{1,3}" | cut -d= -f2 | sort -u
    ' 2>/dev/null | awk -v max="$max_dynamic_dcs" '
        function ip2int(ip,   n, a, i, v) {
            n = split(ip, a, ".")
            if (n != 4) return -1
            v = 0
            for (i = 1; i <= 4; i++) {
                if (a[i] !~ /^[0-9]+$/ || a[i] + 0 > 255) return -1
                v = v * 256 + (a[i] + 0)
            }
            return v
        }
        BEGIN { section = "set"; nm = 0; printed = 0 }
        /^@@SET@@$/ { section = "set"; next }
        /^@@ADDR@@$/ { section = "addr"; next }
        section == "set" {
            cidr = $0
            sub(/\r$/, "", cidr)
            if (cidr == "") next
            slash = index(cidr, "/")
            if (slash == 0) { net = cidr; bits = 32 } else { net = substr(cidr, 1, slash - 1); bits = substr(cidr, slash + 1) + 0 }
            base = ip2int(net)
            if (base < 0) next
            span = 1
            for (b = bits; b < 32; b++) span *= 2
            lo[nm] = base
            hi[nm] = base + span - 1
            nm++
            next
        }
        section == "addr" {
            if (printed >= max) next
            addr = ip2int($0)
            if (addr < 0) next
            for (i = 0; i < nm; i++) {
                if (addr >= lo[i] && addr <= hi[i]) { print $0; printed++; break }
            }
        }
    '
}

current_probe_ips() {
    {
        printf '%s\n' $probe_ips
        discover_active_dc_ips || true
    } | awk 'NF && !seen[$0]++'
}

lane_broken() {
    local ip attempt successes=0 total=0 targets target_count required
    targets="$(current_probe_ips)"
    target_count="$(printf '%s\n' "$targets" | awk 'NF{n++} END{print n+0}')"
    if (( target_count == 0 )); then
        log "probe discovery returned no Telegram DC targets"
        return 0
    fi

    # Require ~80% of all attempts. This tolerates one transient DC while
    # detecting a partially degraded Smart Edge path.
    while read -r ip; do
        [[ -n "$ip" ]] || continue
        for ((attempt=1; attempt<=probe_attempts; attempt++)); do
            total=$((total + 1))
            if timeout "$probe_timeout" bash -c "exec 3<>/dev/tcp/$ip/443" 2>/dev/null; then
                successes=$((successes + 1))
            fi
        done
    done <<< "$targets"

    required=$(( (total * 80 + 99) / 100 ))
    # Preserve the explicit floor for the historical 2-DC/3-attempt case.
    if (( target_count <= 2 && probe_required_successes > required )); then
        required="$probe_required_successes"
    fi
    if (( successes >= required )); then
        return 1
    fi
    log "probe degraded: $successes/$total TCP connects succeeded across $target_count DC(s) (need >=$required); targets=$(echo "$targets" | tr '\n' ',' | sed 's/,$//')"
    return 0
}

haos_stack_broken() {
    # Validate the inner HAOS layer itself, not only end-to-end TCP reachability.
    # Expected healthy state: addon container running, TPROXY listener :12555,
    # fwmark rule present and table 100 routes marked traffic locally.
    timeout "$ssh_command_timeout" ssh -p "$haos_ssh_port" -o BatchMode=yes -o ConnectTimeout=8 "root@$haos_host" \
        "docker inspect -f '{{.State.Running}}' '$addon_container' 2>/dev/null | grep -qx true && \
         docker exec '$addon_container' /usr/bin/healthcheck.sh >/dev/null 2>&1 && \
         ss -lntup 2>/dev/null | grep -q ':12555' && \
         ip rule 2>/dev/null | grep -Eq 'fwmark 0x1.*lookup 100|fwmark 0x1.*table 100' && \
         ip route show table 100 2>/dev/null | grep -q ." \
        >/dev/null 2>&1 || return 0
    # Require a real UDP DNS response, not merely an accepting TCP socket.
    # SERVFAIL still proves the local resolver responds; upstream outages are
    # handled by endpoint selection rather than repeated LAN restarts.
    local name
    for name in example.com github.com; do
        if dig +time=3 +tries=1 "@$haos_host" "$name" A | grep -q 'HEADER'; then
            return 1
        fi
    done
    log "local DNS produced no response for either probe"
    return 0
}

haos_recent_critical_errors() {
    # Treat a burst of fresh transport/DNS failures as degraded even when some
    # Telegram TCP handshakes still succeed. Keep the window short to avoid
    # reacting to historical noise.
    local n
    n="$(timeout "$ssh_command_timeout" ssh -p "$haos_ssh_port" -o BatchMode=yes -o ConnectTimeout=8 "root@$haos_host" \
        "docker logs --since 6m '$addon_container' 2>&1 | grep -Eic 'dns.*timeout|connection reset by peer|i/o timeout|context deadline exceeded|network is unreachable|dial tcp.*timeout' || true" 2>/dev/null || echo 0)"
    [[ "$n" =~ ^[0-9]+$ ]] || n=0
    if (( n >= 6 )); then
        log "HAOS Smart Edge degraded: $n critical transport/DNS errors in last 6m"
        return 0
    fi
    return 1
}

haos_reachable() {
    timeout 8 bash -c "exec 3<>/dev/tcp/$haos_host/$haos_ssh_port" 2>/dev/null
}

restart_addon() {
    timeout "$restart_command_timeout" ssh -p "$haos_ssh_port" -o BatchMode=yes -o ConnectTimeout=10 \
        "root@$haos_host" "ha apps restart '$addon_slug' >/dev/null"
}

failures=0
if [[ -s "$state_file" ]]; then
    failures="$(cat "$state_file")"
fi
[[ "$failures" =~ ^[0-9]+$ ]] || failures=0

stack_bad=0
if haos_reachable; then
    # The Store app is recreated by Supervisor on upgrades. Reapply its finite
    # product budget through the existing local-stack guard, never a new daemon.
    # Both 512 and 768 MiB killed sing-box (2026-10-27; anon RSS reached
    # ~628 MiB). Measured HAOS headroom permits 1280 MiB while retaining
    # >700 MiB available at the ceiling; equal memory/swap caps disable swap.
    if (( dry_run )); then
        log "dry-run: would apply Smart Edge resource budget (1280 MiB, no swap)"
    else
        timeout "$ssh_command_timeout" ssh -p "$haos_ssh_port" -o BatchMode=yes -o ConnectTimeout=8 \
            "root@$haos_host" "docker inspect '$addon_container' >/dev/null 2>&1 && docker update --memory 1280m --memory-swap 1280m --cpus 2 --pids-limit 128 --blkio-weight 100 '$addon_container' >/dev/null" \
            || { log "Smart Edge resource budget could not be applied; continue local health diagnosis"; }
    fi
    if haos_stack_broken; then
        stack_bad=1
    fi
else
    log "HAOS management unreachable; preserve runtime and retry next cycle"
    exit 0
fi

if (( stack_bad == 0 )); then
    # An upstream/provider outage cannot be repaired by restarting healthy LAN
    # DNS. Log end-to-end degradation, but leave working sessions untouched.
    if lane_broken; then
        log "upstream TCP lane degraded but local stack healthy; no restart"
    fi
    if ! protocol_healthy; then
        log "local stack healthy; preserve DNS, HAOS and LAN rules despite protocol degradation"
    fi
    if (( failures > 0 )); then
        log "local stack healthy again after $failures failed cycle(s)"
    fi
    printf '0\n' > "$state_file"
    exit 0
fi

failures=$((failures + 1))
printf '%s\n' "$failures" > "$state_file"
log "lane degraded, consecutive cycles: $failures/$failures_before_action"

if (( failures < failures_before_action )); then
    exit 0
fi

now="$(date +%s)"
last_action=0
if [[ -s "$last_action_file" ]]; then
    last_action="$(cat "$last_action_file")"
fi
[[ "$last_action" =~ ^[0-9]+$ ]] || last_action=0
if (( now - last_action < cooldown_seconds )); then
    log "cooldown active ($((cooldown_seconds - (now - last_action)))s left); skipping restart"
    exit 0
fi

if ! haos_reachable; then
    log "HAOS $haos_host:$haos_ssh_port unreachable; a restart cannot help"
    exit 0
fi

if (( dry_run )); then
    log "dry-run: would restart $addon_container on $haos_host"
    exit 0
fi

log "restarting $addon_container on $haos_host"
printf '%s\n' "$now" > "$last_action_file"
if restart_addon >/dev/null; then
    sleep 25
    if haos_stack_broken; then
        log "restart performed but local stack still broken; next cycles will re-evaluate"
    elif lane_broken; then
        log "restart performed; local stack healthy, upstream TCP lane degraded"
    elif protocol_healthy; then
        log "restart performed; lane healthy again"
    else
        log "restart performed; local stack healthy, protocol degraded; no further restart"
    fi
else
    log "restart command failed"
fi
