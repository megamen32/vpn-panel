#!/bin/sh
# Called under the existing Smart Edge watchdog lock. No new daemon.
set -eu
state_dir=${PUBLIC_INGRESS_STATE_DIR:-/var/run/vpn-panel-public-ingress}
backup_root=${PUBLIC_INGRESS_BACKUP_ROOT:-/root/vpn-panel-public-ingress}
probe_command=${PUBLIC_INGRESS_PROBE_COMMAND:-}
mode=${1:---once}
case "$mode" in --once|--status|--probe|--force-ha|--force-100) ;; *) exit 2;; esac
section() {
    uci -q show firewall | sed -n "s/^\(firewall\.[^.]*\)\.name='$1'$/\1/p"
}
http_section=$(section srv100_http); https_section=$(section srv100_https)
for s in "$http_section" "$https_section"; do
    case "$s" in firewall.*) ;; *) echo 'Missing public redirect' >&2; exit 1;; esac
    [ "$(printf '%s\n' "$s" | wc -l)" -eq 1 ] || exit 1
done
active=$(uci -q get "$https_section.dest_ip")
case "$active" in 10.77.0.12) active=ha;; 10.77.0.11) active=100;; *) echo 'Unknown public ingress target' >&2;exit 1;; esac
if [ "$mode" = --status ]; then
    printf 'active=%s\n' "$active"
    [ ! -f "$state_dir/state" ] || cat "$state_dir/state"
    exit 0
fi
healthy() {
    target=$1
    if [ -n "$probe_command" ]; then "$probe_command" "$target"; return $?; fi
    if [ "$target" = ha ]; then
        ip=10.77.0.12; hp=8080; sp=8443; host=router.example.com
    else
        ip=10.77.0.11; hp=80; sp=443; host=whisper.example.com
    fi
    h=$(curl --noproxy '*' -sS --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code}' -H "Host: $host" "http://$ip:$hp/" 2>/dev/null) || return 1
    case "$h" in 200|301|302|401|403|404|405) ;; *) return 1;; esac
    h=$(curl --noproxy '*' -sS --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code}' --resolve "$host:$sp:$ip" "https://$host:$sp/" 2>/dev/null) || return 1
    case "$h" in 200|301|302|401|403|404|405) return 0;; *) return 1;; esac
}
if [ "$mode" = --probe ]; then
    a=down;b=down;healthy ha && a=up;healthy 100 && b=up
    printf 'haos=%s server100=%s\n' "$a" "$b";[ "$a" = up ];exit $?
fi
umask 077;mkdir -p "$state_dir"
failures=0;recoveries=0
if [ -s "$state_dir/state" ];then
    read -r previous failures recoveries <"$state_dir/state"
    case "$failures:$recoveries" in *[!0-9:]*|:*) failures=0;recoveries=0;; esac
    [ "$previous" = "$active" ] || { failures=0;recoveries=0; }
fi
switch_target() {
    requested=$1
    [ -z "$(uci -q changes firewall)" ] || { echo 'Staged UCI edits preserved; public switch deferred' >&2;return 1; }
    if [ "$requested" = ha ];then dest=10.77.0.12;http=8080;https=8443;else dest=10.77.0.11;http=80;https=443;fi
    optional_http=$(section ha_http);optional_https=$(section ha_https)
    if { [ -n "$optional_http" ] && [ -z "$optional_https" ]; } || { [ -z "$optional_http" ] && [ -n "$optional_https" ]; };then echo 'Partial legacy WAN pair' >&2;return 1;fi
    mkdir -p "$backup_root"
    receipt="$backup_root/$(date -u +%Y%m%dT%H%M%SZ)-$$"
    mkdir "$receipt"; : >"$receipt/redirects"
    for pair in "$http_section:$http" "$https_section:$https" "${optional_http:-none}:$http" "${optional_https:-none}:$https";do
        key=${pair%:*};port=${pair##*:};[ "$key" != none ] || continue
        printf '%s %s %s\n' "$key" "$(uci -q get "$key.dest_ip")" "$(uci -q get "$key.dest_port")" >>"$receipt/redirects"
        uci set "$key.dest_ip=$dest";uci set "$key.dest_port=$port"
    done
    if fw4 check >/dev/null 2>&1 && uci commit firewall && fw4 reload >/dev/null 2>&1 &&
       [ "$(uci -q get "$https_section.dest_ip")" = "$dest" ] && [ "$(uci -q get "$https_section.dest_port")" = "$https" ];then
        printf 'public_ingress=%s receipt=%s\n' "$requested" "$receipt"
        return 0
    fi
    # Restore only our redirect fields, never unrelated firewall/LAN policy.
    while read -r key old_ip old_port;do uci set "$key.dest_ip=$old_ip";uci set "$key.dest_port=$old_port";done <"$receipt/redirects"
    uci commit firewall;fw4 check >/dev/null 2>&1 && fw4 reload >/dev/null 2>&1
    echo 'Public switch failed; owned redirect fields restored' >&2;return 1
}
desired=$active
if [ "$mode" = --force-ha ] || [ "$mode" = --force-100 ];then
    desired=${mode#--force-};healthy "$desired" || { echo 'Requested target failed health check' >&2;exit 1; }
else
    if healthy ha;then
        failures=0;recoveries=$((recoveries+1))
        [ "$active" = ha ] || [ "$recoveries" -lt 3 ] || desired=ha
    else
        recoveries=0;failures=$((failures+1))
        if [ "$active" = ha ] && [ "$failures" -ge 2 ] && healthy 100;then desired=100;fi
    fi
fi
if [ "$desired" != "$active" ];then switch_target "$desired";active=$desired;failures=0;recoveries=0;fi
printf '%s %s %s\n' "$active" "$failures" "$recoveries" >"$state_dir/state.new"
mv "$state_dir/state.new" "$state_dir/state"
