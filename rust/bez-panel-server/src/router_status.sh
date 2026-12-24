echo "wan=$(ip -4 addr show wan 2>/dev/null | awk '/inet/{print $2}' | cut -d/ -f1 | head -n1)"
echo "dns_upstream=$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || echo none)"
echo "policy=$(grep -c '^rebind-domain-ok' /etc/vpn-panel-dnsmasq.d/smart-dns.conf 2>/dev/null || echo 0)"
echo "policy_list=$(grep -oE 'rebind-domain-ok=/[^/]+/' /etc/vpn-panel-dnsmasq.d/smart-dns.conf 2>/dev/null | sed 's|rebind-domain-ok=/||; s|/$||' | tr '\n' ',')"
echo "scope_domains=$(grep -vc '^#' /opt/zapret/ipset/desync-domains.lst 2>/dev/null || echo 0)"
echo "scope_addresses=$(wc -l < /opt/zapret/ipset/blocked-sni.lst 2>/dev/null || echo 0)"
echo "nfqws=$(pidof nfqws 2>/dev/null || echo none)"
echo "strategy=$(grep -oE 'dpi-desync=[a-z0-9]+' /opt/zapret/config 2>/dev/null | head -n1 | cut -d= -f2)"
for s in dnsmasq haproxy xray; do
  if pidof "$s" >/dev/null 2>&1; then echo "svc_$s=running"; else echo "svc_$s=stopped"; fi
done
