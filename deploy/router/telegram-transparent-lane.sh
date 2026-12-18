#!/bin/sh
# Candidate only: OpenWrt marks Telegram CIDRs and policy-routes them to the
# HAOS sing-box TPROXY listener. It deliberately starts no process.

set -eu

# LIVE_APPLY=0 is the default; approval is required for --apply.
LIVE_APPLY="${TELEGRAM_TPROXY_LIVE_APPROVED:-0}"
MODE="${1:---dry-run}"
SET4="telegram_v4"
SET6="telegram_v6"
LEGACY_GITHUB_SET4="github_v4"
MARK="0x1"
MASK="0xff"
TABLE="100"
EDGE_HOST="${TELEGRAM_TPROXY_EDGE_HOST:-10.77.0.12}"
TPROXY_PORT="12555"
BACKUP_PATTERN="/etc/vpn-panel-telegram-lane/backups/telegram_<UTC>.state"
STATE_DIR="${TELEGRAM_TPROXY_STATE_DIR:-/var/run/vpn-panel-telegram-lane}"
PLANNER_HELPER="${BEZ_PLAN_ADAPTER:-/usr/lib/vpn-panel/plan-adapter.sh}"
if [ ! -r "$PLANNER_HELPER" ]; then PLANNER_HELPER="$(dirname "$0")/../shared/bez-plan-adapter.sh"; fi

# Generated address fields: scripts/render-telegram-lan-policy.py
ipv4="91.108.56.0/22 91.108.4.0/22 91.108.8.0/22 91.108.16.0/22 91.108.12.0/22 149.154.160.0/20 91.105.192.0/23 91.108.20.0/22 185.76.151.0/24 194.221.250.50/32 95.161.64.100/32"
ipv6="2001:b28:f23d::/48 2001:b28:f23f::/48 2001:67c:4e8::/48 2001:b28:f23c::/48 2a0a:f280::/32"

cleanup_legacy_github() {
  iptables -t mangle -D PREROUTING -i br-lan -m set --match-set "$LEGACY_GITHUB_SET4" dst -j MARK --set-xmark 0x1/0x1 2>/dev/null || true
  ipset destroy "$LEGACY_GITHUB_SET4" 2>/dev/null || true
}

rollback() {
  iptables -t mangle -D PREROUTING -i br-lan -m set --match-set "$SET4" dst -j MARK --set-xmark 0x1/0x1 2>/dev/null || true
  ip6tables -t mangle -D PREROUTING -i br-lan -m set --match-set "$SET6" dst -j MARK --set-xmark 0x1/0x1 2>/dev/null || true
  cleanup_legacy_github
  ip rule del priority 1000 fwmark "$MARK/$MASK" table "$TABLE" 2>/dev/null || true
  ip rule del priority 10010 fwmark "$MARK/$MASK" table "$TABLE" 2>/dev/null || true
  ip rule del priority 10009 to 149.154.160.0/20 table "$TABLE" 2>/dev/null || true
  ip route flush table "$TABLE" 2>/dev/null || true
  ipset destroy "$SET4" 2>/dev/null || true
  ipset destroy "$SET6" 2>/dev/null || true
}

probe_edge() (
  # BusyBox nc on OpenWrt has no -z/-w (and there is no timeout applet):
  # terminate only this probe, including the timer's own sleep on early success.
  nc "$EDGE_HOST" "$TPROXY_PORT" </dev/null >/dev/null 2>&1 &
  probe_pid=$!
  (
    timer_sleep=
    trap '[ -z "$timer_sleep" ] || { kill "$timer_sleep" 2>/dev/null || :; wait "$timer_sleep" 2>/dev/null || :; }; exit 0' TERM INT HUP
    sleep 3 & timer_sleep=$!
    wait "$timer_sleep" || exit 0
    timer_sleep=
    kill -KILL "$probe_pid" 2>/dev/null || :
  ) &
  timer_pid=$!
  trap 'kill "$timer_pid" "$probe_pid" 2>/dev/null || :; wait "$timer_pid" 2>/dev/null || :; wait "$probe_pid" 2>/dev/null || :' EXIT
  trap 'exit 143' TERM HUP
  trap 'exit 130' INT
  result=0
  wait "$probe_pid" || result=$?
  kill "$timer_pid" 2>/dev/null || :
  wait "$timer_pid" 2>/dev/null || :
  trap - EXIT
  exit "$result"
)

lane_active() {
  # Read once, then compare in one awk process: never fork per address on this
  # small router. A surviving set with a missing member is still a broken lane.
  members="$(ipset save "$SET4" 2>/dev/null)" || return 1
  printf '%s\n' "$members" | awk -v expected="$ipv4" -v set_name="$SET4" '
    function key(cidr) { sub(/\/32$/, "", cidr); return cidr }
    $1 == "add" && $2 == set_name { present[key($3)] = 1 }
    END {
      n = split(expected, required, " ")
      for (i = 1; i <= n; i++) if (!present[key(required[i])]) exit 1
    }
  ' || return 1
  iptables -t mangle -C PREROUTING -i br-lan -m set --match-set "$SET4" dst -j MARK --set-xmark 0x1/0x1 2>/dev/null || return 1
  ip rule show | grep -q "^1000:.*fwmark $MARK/$MASK.*lookup $TABLE" || return 1
  ip route show table "$TABLE" | awk -v edge="$EDGE_HOST" '
    {
      lan = 0
      for (i = 1; i < NF; i++) if ($i == "dev" && $(i + 1) == "br-lan") lan = 1
      if (lan && $1 == "default" && $2 == "via" && $3 == edge) default_ok = 1
      if (lan && $1 == "10.77.0.0/24") connected_ok = 1
    }
    END { exit !(default_ok && connected_ok) }
  '
}

lane_configured() {
  # Detect a partial or active policy without mutating it when HAOS is down.
  ipset list "$SET4" >/dev/null 2>&1 || ipset list "$SET6" >/dev/null 2>&1
}

apply() {
  [ "$LIVE_APPLY" = 1 ] || { echo "refusing live apply: TELEGRAM_TPROXY_LIVE_APPROVED=1 required" >&2; exit 2; }
  cleanup_legacy_github
  ipset create "$SET4" hash:net family inet -exist
  # IPv6 steering is intentionally deferred: the LAN currently has no global
  # IPv6 route, and enabling a mark without a complete v6 return path would
  # blackhole Telegram instead of failing open.
  for cidr in $ipv4; do ipset add "$SET4" "$cidr" -exist; done
  iptables -t mangle -C PREROUTING -i br-lan -m set --match-set "$SET4" dst -j MARK --set-xmark 0x1/0x1 2>/dev/null || \
    iptables -t mangle -A PREROUTING -i br-lan -m set --match-set "$SET4" dst -j MARK --set-xmark 0x1/0x1
  # Must run before mwan3's 2001/2002 rules; those preserve the low bit but
  # otherwise would send the packet to the WAN table first.
  ip rule add priority 1000 fwmark "$MARK/$MASK" table "$TABLE" 2>/dev/null || true
  # A policy table needs its own connected LAN route before using HAOS as a gateway.
  ip route replace 10.77.0.0/24 dev br-lan scope link table "$TABLE"
  ip route replace default via "$EDGE_HOST" dev br-lan table "$TABLE"
}

watchdog_round() {
  [ -r "$PLANNER_HELPER" ] || { echo 'Shared planner adapter unavailable; Telegram steering unchanged' >&2; return 1; }
  . "$PLANNER_HELPER"
  # Context is an address identity, never shell or JSON source.
  case "$EDGE_HOST" in ''|*[!0-9A-Za-z._:-]*) return 1 ;; esac
  opaque_state=$(bez_plan_state "$STATE_DIR/planner.json") || return 1
  edge_ok=false
  if probe_edge; then edge_ok=true; fi
  edge_checked="$(date +%s)000"
  policy_ok=false
  if lane_active; then policy_ok=true; fi
  now_ms="$(date +%s)000"
  request=$(printf '{"family":"local_repair","schema_version":1,"now_ms":%s,"context":"telegram-table100:%s:12555","target":"router_telegram_lane","desired_enabled":true,"prerequisite":{"ok":%s,"checked_at_ms":%s},"local":{"ok":%s,"checked_at_ms":%s},"upstream":null,"state":%s}' \
    "$now_ms" "$EDGE_HOST" "$edge_ok" "$edge_checked" "$policy_ok" "$now_ms" "$opaque_state")
  bez_plan_call local_repair "$request" "$STATE_DIR/planner.json" || { echo 'Shared planner failed; Telegram steering unchanged' >&2; return 1; }
  case "$BEZ_PLAN_ACTION:$BEZ_PLAN_TARGET" in
    repair:router_telegram_lane) LIVE_APPLY=1 apply ;;
    hold:router_telegram_lane)
      if [ "$edge_ok" = false ] && lane_configured; then
        echo "HAOS Telegram TPROXY unavailable; leaving Telegram steering unchanged" >&2
      fi
      ;;
    *) echo 'Unexpected planner intent; Telegram steering unchanged' >&2; return 1 ;;
  esac
}

watchdog() {
  umask 077
  mkdir -p "$STATE_DIR"
  exec 9>"$STATE_DIR/lock"
  flock -n 9 || return 0
  if [ "$MODE" = --watchdog-once ]; then watchdog_round; return; fi
  while :; do
    watchdog_round || echo 'Telegram policy observation failed; retrying next cycle' >&2
    sleep 10
  done
}

case "$MODE" in
  --dry-run|--check)
    echo "Telegram transparent lane candidate (dry-run only; LIVE_APPLY=$LIVE_APPLY)"
    echo "backup=$BACKUP_PATTERN"
    echo "ipset create $SET4 hash:net family inet"
    for cidr in $ipv4; do echo "ipset add $SET4 $cidr"; done
    echo "remove legacy GitHub interception set $LEGACY_GITHUB_SET4"
    echo "ipset create $SET6 hash:net family inet6"
    for cidr in $ipv6; do echo "ipset add $SET6 $cidr"; done
    echo "iptables -t mangle -A PREROUTING -m set --match-set $SET4 dst -j MARK --set-mark $MARK/$MASK"
    echo "ip6tables -t mangle -A PREROUTING -m set --match-set $SET6 dst -j MARK --set-mark $MARK/$MASK"
    echo "ip rule add fwmark $MARK/$MASK table $TABLE"
    echo "ip route add default via $EDGE_HOST table $TABLE"
    echo "target=haos:$EDGE_HOST:$TPROXY_PORT"
    echo "automatic_rollback=disabled"
    ;;
  --rollback)
    rollback
    ;;
  --apply)
    apply
    ;;
  --watchdog|--watchdog-once)
    watchdog
    ;;
  *)
    echo "usage: $0 [--dry-run|--check|--rollback|--apply|--watchdog|--watchdog-once]" >&2
    exit 2
    ;;
esac
