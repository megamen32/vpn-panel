#!/bin/sh
# Public SSH ingress to the HAOS host + hardening of the router's own SSH.
#
# The owner runs six machines behind one OpenWrt WAN, and every machine has
# exactly one public SSH port: 22 + the host id.
#
#   224   -> 10.77.0.48   mac-mini      (ssh_mac_mini)
#   2244  -> 10.77.0.40   server-44     (ssh44)
#   2288  -> 10.77.0.41  server-88     (ssh88)
#   22104 -> 10.77.0.11 server-100     (ssh100)
#   22101 -> 10.77.0.12 HAOS           (ssh101, this script)
#
# HAOS runs OpenSSH on 2228 (root login, key + password auth), so the public
# port 22101 is DNAT-ed to 10.77.0.12:2228:
#
#   ssh -p 22101 root@<public ip>
#
# The forward is declared in deploy/public-ingress/topology.json
# (router.sshIngress). The router's own SSH is hardened in the same pass:
#   - dropbear on 22 is bound to the lan interface only, so the WAN IP has
#     no listener at all (a bare tcp/22 on the WAN looks like an open SSH
#     port to every scanner, even when the session is dropped);
#   - an explicit wan reject for tcp/22 stays in place as a second layer;
#   - the WAN-facing dropbear instance (22001) is key-only: no password
#     brute force from the internet. The lan instance (22) keeps password
#     auth for local administration.
#
# The HAOS root password is stored outside the repo:
#   server-100: /root/.haos-root-credentials
#
# Usage: ssh-ingress.sh [--dry-run|--apply|--status]
set -eu

mode="${1:---dry-run}"
target_ip="10.77.0.12"
target_port="2228"
router_ssh_wan_port="22001"

drop_section_key() {
  # named uci section, e.g. firewall.ssh101
  uci -q delete "firewall.$1" || true
}

drop_by_name() {
  # anonymous section carrying a given .name option
  label="$1"
  while :; do
    section="$(uci show firewall 2>/dev/null \
      | sed -n "s/^firewall\.\(@redirect\[[0-9]*\]\)\.name='$label'\$/\1/p" | head -n1)"
    [ -n "$section" ] || break
    uci -q delete "firewall.$section" || true
  done
}

drop_legacy() {
  # Pre-scheme leftovers: the internal port exposed as-is (ssh_haos, 2228)
  # and an earlier wrong guess (ha_ssh_22, 22). The public port for HAOS is
  # 22101 only, like every other machine.
  drop_section_key ssh_haos
  drop_section_key ha_ssh_22
  drop_by_name "HAOS SSH 2228"
  drop_by_name "HAOS SSH 22"
  drop_by_name "ssh_haos"
  drop_by_name "ha_ssh_22"
}

configure_redirect() {
  label="$1"
  src_port="$2"
  human="$3"
  drop_section_key "$label"
  uci set "firewall.$label=redirect"
  uci set "firewall.$label.name=$human"
  uci set "firewall.$label.src=wan"
  uci set "firewall.$label.src_dport=$src_port"
  uci set "firewall.$label.dest=lan"
  uci set "firewall.$label.dest_ip=$target_ip"
  uci set "firewall.$label.dest_port=$target_port"
  uci set "firewall.$label.proto=tcp"
  uci set "firewall.$label.target=DNAT"
}

harden_router_ssh() {
  # 1) the router's own SSH on 22 must not listen on the WAN interface
  uci set dropbear.main.Interface='lan'

  # 2) explicit wan reject for tcp/22 (second layer if the binding is lost)
  drop_section_key ha_wan_deny_22
  uci set firewall.ha_wan_deny_22='rule'
  uci set firewall.ha_wan_deny_22.name='Deny SSH 22 from WAN'
  uci set firewall.ha_wan_deny_22.src='wan'
  uci set firewall.ha_wan_deny_22.proto='tcp'
  uci set firewall.ha_wan_deny_22.dest_port='22'
  uci set firewall.ha_wan_deny_22.target='REJECT'

  # 3) the WAN-facing dropbear instance is key-only
  instance="$(uci show dropbear 2>/dev/null \
    | sed -n "s/^dropbear\.\(@dropbear\[[0-9]*\]\)\.Port='$router_ssh_wan_port'\$/\1/p" | head -n1)"
  if [ -n "$instance" ]; then
    uci -q delete "dropbear.$instance.PasswordAuth" || true
    uci -q delete "dropbear.$instance.RootPasswordAuth" || true
    uci set "dropbear.$instance.PasswordAuth=off"
    uci set "dropbear.$instance.RootPasswordAuth=off"
  fi
}

usage() {
  echo "HAOS SSH ingress: wan tcp/22101 -> $target_ip:$target_port"
  uci show firewall 2>/dev/null \
    | grep -E "firewall\.ssh101\.(name|src_dport|dest_ip|dest_port)=" || true
  echo "router SSH: 22 -> lan only; wan $router_ssh_wan_port -> key only"
  uci show dropbear 2>/dev/null | grep -E "Interface|PasswordAuth" || true
}

dry_run() {
  drop_legacy
  configure_redirect ssh101 22101 "HAOS SSH 22101"
  harden_router_ssh
  trap 'uci revert firewall; uci revert dropbear' INT TERM HUP EXIT
  fw4 check
  uci revert firewall
  uci revert dropbear
  trap - INT TERM HUP EXIT
  echo "Validated WAN tcp/22101 -> $target_ip:$target_port and router SSH hardening"
}

apply() {
  timestamp="$(date -u +%Y%m%d_%H%M%S)"
  backup="/etc/config/firewall.bak_ssh_ingress_$timestamp"
  dropbear_backup="/etc/config/dropbear.bak_ssh_ingress_$timestamp"
  cp -a /etc/config/firewall "$backup"
  cp -a /etc/config/dropbear "$dropbear_backup"
  rollback_on_error() {
    cp -a "$backup" /etc/config/firewall
    cp -a "$dropbear_backup" /etc/config/dropbear
    uci revert firewall || true
    uci revert dropbear || true
    /etc/init.d/dropbear restart >/dev/null 2>&1 || true
    /etc/init.d/firewall reload >/dev/null 2>&1 || true
  }
  trap rollback_on_error INT TERM HUP EXIT
  drop_legacy
  configure_redirect ssh101 22101 "HAOS SSH 22101"
  harden_router_ssh
  fw4 check
  uci commit firewall
  uci commit dropbear
  /etc/init.d/firewall reload
  # dropbear restart last: it drops the listener, existing sessions survive
  /etc/init.d/dropbear restart
  trap - INT TERM HUP EXIT
  echo "Applied. backups: $backup , $dropbear_backup"
  usage
}

case "$mode" in
  --dry-run) dry_run ;;
  --apply) apply ;;
  --status) usage ;;
  *)
    echo "Usage: $0 [--dry-run|--apply|--status]" >&2
    exit 2
    ;;
esac
