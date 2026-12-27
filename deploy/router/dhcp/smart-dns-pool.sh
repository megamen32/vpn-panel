#!/bin/sh
# One router DNS pool contract. Domain writers must preserve it; only the
# explicit failover installer calls smart_dns_pool_stage under this lock.
smart_dns_primary_upstream=${SMART_DNS_PRIMARY_UPSTREAM:-10.77.0.12}
smart_dns_backup_upstream=${SMART_DNS_BACKUP_UPSTREAM:-192.168.2.254#2053}
smart_dns_pool_lock_dir=${SMART_EDGE_FAILOVER_STATE_DIR:-/var/run/vpn-panel-smart-edge-failover}

smart_dns_pool_lock() {
    mkdir -p "$smart_dns_pool_lock_dir" || return 1
    exec 9>"$smart_dns_pool_lock_dir/lock"
    attempt=0
    until flock -n 9; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 90 ] || { echo 'Router SmartDNS writer lock timeout' >&2; return 1; }
        sleep 1
    done
}

smart_dns_pool_check() {
    [ "$(uci -q get 'dhcp.@dnsmasq[0].server')" = "$smart_dns_primary_upstream $smart_dns_backup_upstream" ] &&
        [ "$(uci -q get 'dhcp.@dnsmasq[0].allservers')" = 1 ] &&
        [ "$(uci -q get 'dhcp.@dnsmasq[0].noresolv')" = 1 ]
}

smart_dns_pool_stage() {
    uci -q delete 'dhcp.@dnsmasq[0].server' || :
    uci add_list "dhcp.@dnsmasq[0].server=$smart_dns_primary_upstream" &&
        uci add_list "dhcp.@dnsmasq[0].server=$smart_dns_backup_upstream" &&
        uci set 'dhcp.@dnsmasq[0].allservers=1' &&
        uci set 'dhcp.@dnsmasq[0].noresolv=1'
}

smart_dns_pool_runtime_check() {
    grep -Fqx "server=$smart_dns_primary_upstream" "$1" &&
        grep -Fqx "server=$smart_dns_backup_upstream" "$1" &&
        grep -Fqx all-servers "$1" && grep -Fqx no-resolv "$1"
}
