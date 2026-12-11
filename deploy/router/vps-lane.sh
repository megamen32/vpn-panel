#!/bin/sh
set -eu
primary=10.77.0.12
backup=10.77.0.40
run() {
    if [ "${preview:-0}" = 1 ]; then echo "$*"; else "$@"; fi
}
ipt() { run iptables -t mangle "$@"; }
ensure() {
    if [ "${preview:-0}" = 1 ] || ! iptables -t mangle -C "$@" 2>/dev/null; then ipt -A "$@"; fi
}
online() {
    nc "$1" 12556 </dev/null >/dev/null 2>&1 & probe=$!
    (sleep 2; kill "$probe" 2>/dev/null || :) & timer=$!
    result=0; wait "$probe" || result=$?
    kill "$timer" 2>/dev/null || :; wait "$timer" 2>/dev/null || :
    return "$result"
}
apply() {
    run ipset create vps_lane4 hash:ip -exist
    for ip in 192.0.2.15 192.0.2.10 192.0.2.16; do run ipset add vps_lane4 "$ip" -exist; done
    run ip route replace default via "$1" dev br-lan table 164
    if ! ip rule show | grep -q '^964:.*fwmark 0x40/0x40 lookup 164' || [ "${preview:-0}" = 1 ]; then run ip rule add pref 964 fwmark 0x40/0x40 table 164; fi
    if [ "${preview:-0}" = 1 ] || ! iptables -t mangle -S VPS_LANE >/dev/null 2>&1; then ipt -N VPS_LANE; fi
    ensure VPS_LANE -s "$primary" -j RETURN
    ensure VPS_LANE -s "$backup" -j RETURN
    ensure VPS_LANE -j MARK --set-xmark 0x40/0x40
    ensure PREROUTING -i br-lan -p tcp -m set --match-set vps_lane4 dst -j VPS_LANE
}
off() {
    if [ "${preview:-0}" = 1 ] || iptables -t mangle -C PREROUTING -i br-lan -p tcp -m set --match-set vps_lane4 dst -j VPS_LANE 2>/dev/null; then
        ipt -D PREROUTING -i br-lan -p tcp -m set --match-set vps_lane4 dst -j VPS_LANE
    fi
    if [ "${preview:-0}" = 1 ] || iptables -t mangle -S VPS_LANE >/dev/null 2>&1; then ipt -F VPS_LANE; ipt -X VPS_LANE; fi
    run ip rule del pref 964 fwmark 0x40/0x40 table 164 2>/dev/null || :
    run ip route del default table 164 2>/dev/null || :
    run ipset destroy vps_lane4 2>/dev/null || :
}
select_host() {
    if online "$primary"; then apply "$primary"; elif online "$backup"; then apply "$backup"; else off; fi
}
case "${1:-}" in
    --dry-run) preview=1; apply "$primary"; echo '# Backup route'; run ip route replace default via "$backup" dev br-lan table 164; echo '# Both down / rollback'; off;;
    --apply) select_host;;
    --watch) while :; do select_host; sleep 5; done;;
    --rollback) off;;
    --status) ip rule show; ip route show table 164; iptables -t mangle -vnL VPS_LANE;;
    *) exit 2;;
esac
