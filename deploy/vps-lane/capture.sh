#!/bin/sh
set -eu
# Reinstall the private table atomically after host boot or container restart.
nft list table inet vps_lane >/dev/null 2>&1 || nft add table inet vps_lane
nft -f - <<RULES
delete table inet vps_lane
table inet vps_lane {
 chain incoming {
  type filter hook prerouting priority mangle; policy accept;
  iifname "$LAN_DEV" ip daddr { 192.0.2.15, 192.0.2.10, 192.0.2.16 } meta l4proto tcp counter tproxy ip to :12556 meta mark set 0x40 accept
 }
}
RULES
# Mark-aware source validation must resolve the LAN client on the ingress link.
ip route replace 10.77.0.0/24 dev "$LAN_DEV" scope link table 164
ip route replace local default dev lo table 164
ip rule show | grep -q 'fwmark 0x40/0xff lookup 164' || ip rule add pref 964 fwmark 0x40/0xff lookup 164
exec sleep infinity
