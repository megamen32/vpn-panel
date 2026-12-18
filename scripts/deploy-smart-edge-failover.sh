#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_dir="$script_dir/../deploy/router/transparent-smart-edge"
pool_source="$script_dir/../deploy/router/dhcp/smart-dns-pool.sh"
mode="${1:---check}"
router=root@10.77.0.10
[[ "$mode" == --check || "$mode" == --apply || "$mode" == --update-controller ]] || { echo "usage: $0 [--check|--apply|--update-controller]" >&2; exit 2; }
# A packaged source release may supply the exact revision exported by the
# canonical policy owner. Both authenticated consumers are still read afresh.
if [[ "$mode" == --update-controller ]]; then
  expected_revision="${SMART_EDGE_POLICY_REVISION:-}"
  if [[ -z "$expected_revision" ]]; then
    expected_revision="$("$script_dir/../node_modules/.bin/tsx" "$script_dir/../src/cli/export-smart-dns-policy.ts" --revision)"
  fi
  [[ "$expected_revision" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid canonical SmartDNS policy revision' >&2; exit 1; }
  exec bash "$script_dir/router-controller-update.sh" smart-edge "$router" "$expected_revision"
fi
sh -n "$source_dir/failover.sh"
sh -n "$source_dir/failover.init"
sh -n "$source_dir/public-ingress-failover.sh"
sh -n "$pool_source"
ssh -o BatchMode=yes -o ConnectTimeout=5 "$router" 'set -e; for command in uci fw4 curl nc nslookup ip nft flock; do command -v "$command" >/dev/null; done; test -x /etc/init.d/dnsmasq; fw4 check >/dev/null 2>&1'
# Whole config hashes must differ: ports, upstreams and credentials belong to
# each target. Compare the authenticated, actually applied policy revision.
expected_revision="$("$script_dir/../node_modules/.bin/tsx" "$script_dir/../src/cli/export-smart-dns-policy.ts" --revision)"
primary_revision="$(ssh -o BatchMode=yes -o ConnectTimeout=5 -p 2228 root@10.77.0.12 'docker exec app_00000000_bezrabotnyi_transparent_smart_edge python3 /usr/bin/apply-smartdns-policy.py --status' | jq -er '.appliedPolicyRevision')"
backup_revision="$(ssh -o BatchMode=yes -o ConnectTimeout=5 vpnuser@10.77.0.40 'sudo -n docker exec vpn-smart-edge-standby python3 /usr/bin/apply-smartdns-policy.py --status' | jq -er '.appliedPolicyRevision')"
[[ "$expected_revision" =~ ^[0-9a-f]{64}$ && "$primary_revision" == "$expected_revision" && "$backup_revision" == "$expected_revision" ]] || {
  echo 'SmartDNS policy differs or cannot be verified; dual DNS migration refused.' >&2; exit 1;
}
if [[ "$mode" == --check ]]; then
    echo 'Smart Edge failover: синтаксис и возможности роутера проверены; изменений нет.'
    exit 0
fi
bash "$script_dir/verify-router-planner.sh" "$router"
stage="/tmp/vpn-panel-failover-install-$(date -u +%Y%m%dT%H%M%SZ)-$$"
ssh "$router" "umask 077; mkdir '$stage'"
trap 'ssh "$router" "rm -rf '\''$stage'\''" >/dev/null 2>&1 || true' EXIT
scp "$source_dir/failover.sh" "$source_dir/failover.init" "$source_dir/public-ingress-failover.sh" "$pool_source" "$router:$stage/"
ssh "$router" sh -s -- "$stage" <<'REMOTE'
set -eu
stage=$1
sh -n "$stage/failover.sh"
sh -n "$stage/failover.init"
sh -n "$stage/smart-dns-pool.sh"
. "$stage/smart-dns-pool.sh"
backup=/root/vpn-panel-smart-edge-failover/install-$(date -u +%Y%m%dT%H%M%SZ).$$
mkdir -p "$backup"
chmod 700 "$backup"
for file in /usr/sbin/smart-edge-failover /etc/init.d/smart-edge-failover /usr/sbin/public-ingress-failover /usr/lib/vpn-panel-smart-dns-pool.sh /usr/sbin/router-dns-standby /etc/init.d/router-dns-standby; do
    if [ -f "$file" ]; then cp -p "$file" "$backup/$(echo "$file" | tr / _)"; fi
done
smart_dns_pool_lock
[ -z "$(uci -q changes firewall)$(uci -q changes dhcp)" ] || { echo 'Pending UCI changes; migration refused' >&2; exit 1; }
cp -p /etc/config/dhcp "$backup/dhcp"
for target in '10.77.0.12' '10.77.0.40:2053'; do
    nslookup chatgpt.com "$target" | grep -q '203.0.113.1' || { echo "DNS probe failed: $target" >&2; exit 1; }
    nslookup example.com "$target" >/dev/null 2>&1 || { echo "Direct DNS probe failed: $target" >&2; exit 1; }
done
changed_dns=0
installed=0
legacy_enabled=0
legacy_running=0
legacy_changed=0
if [ -x /etc/init.d/router-dns-standby ]; then
    /etc/init.d/router-dns-standby enabled >/dev/null 2>&1 && legacy_enabled=1
    /etc/init.d/router-dns-standby status >/dev/null 2>&1 && legacy_running=1
fi
rollback() {
    rc=$?
    trap - EXIT HUP INT TERM
    if [ "$rc" -ne 0 ]; then
        if [ "$installed" -eq 1 ]; then
            cp -p "$backup/_usr_sbin_smart-edge-failover" /usr/sbin/smart-edge-failover || true
            cp -p "$backup/_etc_init.d_smart-edge-failover" /etc/init.d/smart-edge-failover || true
            if [ -f "$backup/_usr_sbin_public-ingress-failover" ]; then
                cp -p "$backup/_usr_sbin_public-ingress-failover" /usr/sbin/public-ingress-failover || true
            fi
            if [ -f "$backup/_usr_lib_vpn-panel-smart-dns-pool.sh" ]; then
                cp -p "$backup/_usr_lib_vpn-panel-smart-dns-pool.sh" /usr/lib/vpn-panel-smart-dns-pool.sh || true
            else
                rm -f /usr/lib/vpn-panel-smart-dns-pool.sh
            fi
        fi
        if [ "$changed_dns" -eq 1 ]; then
            uci -q revert dhcp || true
            cp -p "$backup/dhcp" /etc/config/dhcp || true
            /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
        fi
        if [ "$installed" -eq 1 ]; then /etc/init.d/smart-edge-failover restart || true; fi
        if [ "$legacy_changed" -eq 1 ]; then
            [ "$legacy_enabled" -eq 0 ] || /etc/init.d/router-dns-standby enable || true
            [ "$legacy_running" -eq 0 ] || /etc/init.d/router-dns-standby start || true
        fi
        echo "Installation failed, rollback attempted; backup: $backup" >&2
    fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
if ! smart_dns_pool_check; then
    changed_dns=1
    smart_dns_pool_stage
    if ! uci commit dhcp || ! /etc/init.d/dnsmasq reload >/dev/null 2>&1; then
        echo 'DNS migration failed' >&2; exit 1
    fi
    dns_ready=0
    for attempt in $(seq 1 20); do
        if nslookup chatgpt.com 10.77.0.10 2>/dev/null | grep -q '203.0.113.1'; then
            dns_ready=1
            break
        fi
        sleep 1
    done
    [ "$dns_ready" = 1 ] || { echo 'DNS verification failed' >&2; exit 1; }
fi
installed=1
mkdir -p /usr/lib
cp "$stage/smart-dns-pool.sh" /usr/lib/vpn-panel-smart-dns-pool.sh
chmod 0644 /usr/lib/vpn-panel-smart-dns-pool.sh
cp "$stage/public-ingress-failover.sh" /usr/sbin/public-ingress-failover
chmod 755 /usr/sbin/public-ingress-failover
cp "$stage/failover.sh" /usr/sbin/smart-edge-failover
cp "$stage/failover.init" /etc/init.d/smart-edge-failover
chmod 755 /usr/sbin/smart-edge-failover /etc/init.d/smart-edge-failover
for persistent in /usr/lib/vpn-panel-smart-dns-pool.sh /usr/sbin/vpn-panel-configure-smart-dns /usr/sbin/smart-edge-failover /etc/init.d/smart-edge-failover; do
    grep -Fxq "$persistent" /etc/sysupgrade.conf 2>/dev/null || printf '%s\n' "$persistent" >>/etc/sysupgrade.conf
done
mkdir -p /etc/vpn-panel-smart-edge-failover
touch /etc/vpn-panel-smart-edge-failover/enabled
/etc/init.d/smart-edge-failover enable
/etc/init.d/smart-edge-failover restart
smart_dns_pool_check
/etc/init.d/smart-edge-failover enabled
/etc/init.d/smart-edge-failover status
# Retire the competing legacy writer only after the canonical pool/controller
# passed verification. Keep its script and backup for deliberate rollback.
if [ -x /etc/init.d/router-dns-standby ]; then
    legacy_changed=1
    /etc/init.d/router-dns-standby stop
    /etc/init.d/router-dns-standby disable
fi
trap - EXIT HUP INT TERM
flock -u 9
/usr/sbin/smart-edge-failover --status
echo "Installed Smart Edge controller; backup: $backup"
REMOTE
