. /usr/lib/vpn-panel-smart-dns-pool.sh
smart_dns_pool_lock
work=$(mktemp -d /tmp/panel-converge.XXXXXX)
stage=none
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ "$stage" != none ]; then
        # Restore only the failed stage. A successful firewall repair survives
        # a later DNS failure and will be skipped on the next tick.
        uci revert "$stage" || :
        cp -a "$work/$stage" "/etc/config/$stage"
        if [ "$stage" = dhcp ]; then
            for file in "$policy" "$rules"; do
                if [ -f "$work/${file##*/}" ]; then
                    cp -a "$work/${file##*/}" "$file"
                else
                    rm -f "$file"
                fi
            done
            /etc/init.d/dnsmasq restart
        else
            /etc/init.d/firewall reload
        fi
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
verify() {
    actual=$(sha256sum < "$1")
    [ "${actual%% *}" = "$2" ] || { echo "router state changed or input incomplete" >&2; exit 1; }
}
begin() {
    pending=$(uci changes "$1")
    [ -z "$pending" ] || { echo "uncommitted $1 changes" >&2; exit 1; }
    cp -a "/etc/config/$1" "$work/$1"
    stage=$1
}
snapshot > "$work/snapshot"
verify "$work/snapshot" "$expected"
if [ "$dns" = yes ]; then
    cat > "$work/rules"
    verify "$work/rules" "$digest"
    sed 's|^|rebind-domain-ok=/|;s|$|/|' "$work/rules" > "$work/policy"
    /usr/sbin/dnsmasq --test --conf-file="$work/policy"
fi
if [ "$firewall" = yes ]; then
    begin firewall
    repair_redirects
    uci commit firewall
    /etc/init.d/firewall reload
    stage=none
fi
if [ "$dns" = yes ]; then
    for file in "$policy" "$rules"; do
        if [ -f "$file" ]; then cp -a "$file" "$work/"; fi
    done
    begin dhcp
    mkdir -p "${policy%/*}"
    cp "$work/policy" "$policy"
    cp "$work/rules" "$rules"
    chmod 0644 "$policy" "$rules"
    if [ "$settings" = yes ]; then
        # Only the pool installer owns server and allservers.
        uci set 'dhcp.@dnsmasq[0].noresolv=1'
        uci set "dhcp.@dnsmasq[0].confdir=${policy%/*}"
        options=$(uci -q get dhcp.lan.dhcp_option || :)
        set -f
        for option in $options; do
            case "$option" in 6,*) uci del_list "dhcp.lan.dhcp_option=$option";; esac
        done
        uci add_list "dhcp.lan.dhcp_option=6,$router"
        uci commit dhcp
    fi
    /etc/init.d/dnsmasq restart
    stage=none
fi
