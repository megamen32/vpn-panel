set -eu
policy=/etc/vpn-panel-dnsmasq.d/smart-dns.conf
rules=/etc/vpn-panel-smart-dns.domains
snapshot() {
    if [ -f /etc/vpn-panel-smart-edge-failover/enabled ]; then echo managed=1; fi
    uci -q show firewall
    for key in noresolv server confdir; do
        echo "$key=$(uci -q get "dhcp.@dnsmasq[0].$key" || :)"
    done
    echo "dhcp_option=$(uci -q get dhcp.lan.dhcp_option || :)"
    echo ---POLICY---
    if [ -f "$policy" ]; then cat "$policy"; fi
    printf '\n---RULES---\n'
    if [ -f "$rules" ]; then cat "$rules"; fi
}
