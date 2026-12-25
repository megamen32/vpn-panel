#!/usr/bin/env bash
set -euo pipefail

panel_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
router="${LAN_SMART_EDGE_ROUTER:-root@10.77.0.10}"
haos_ip="${LAN_SMART_EDGE_HAOS_IP:-10.77.0.12}"
router_ip="${LAN_SMART_EDGE_ROUTER_IP:-10.77.0.10}"
lan_cidr="${LAN_SMART_EDGE_LAN_CIDR:-10.77.0.0/24}"
public_edge_ip="${LAN_SMART_DNS_PUBLIC_EDGE_IP:-203.0.113.1}"
router_script="$panel_dir/deploy/router/transparent-smart-edge/apply.sh"
router_dns_script="$panel_dir/deploy/router/dhcp/configure-smart-dns.sh"
router_dns_pool_script="$panel_dir/deploy/router/dhcp/smart-dns-pool.sh"
action="${1:---apply}"

render_packaged_router_dns() {
  node "$panel_dir/scripts/render-openwrt-native-package.mjs" "$panel_dir"     "${BEZ_PANEL_NATIVE_OPENWRT_PACKAGE:-}" "${VPN_PANEL_SMART_DNS_POLICY:-}" "$1"
}

if [[ "$action" == --openwrt-render-preflight ]]; then
  [[ $# -eq 2 && -n "$2" ]] || { echo "Use --openwrt-render-preflight with one output path" >&2; exit 2; }
  [[ -n "${BEZ_PANEL_NATIVE_OPENWRT_PACKAGE:-}" ]] || {
    echo "--openwrt-render-preflight requires BEZ_PANEL_NATIVE_OPENWRT_PACKAGE" >&2
    exit 2
  }
  render_packaged_router_dns "$2"
  exit
fi

mkdir -p "$panel_dir/.tmp"
router_dns_rules="$(mktemp "$panel_dir/.tmp/openwrt-smart-dns.XXXXXX")"
trap 'rm -f "$router_dns_rules"' EXIT

remote_run() {
  local remote_action="$1"
  local backup="${2:-}"
  ssh -o BatchMode=yes "$router" \
    "sh -s -- '$remote_action' '$haos_ip' '$router_ip' '$lan_cidr' '$public_edge_ip' '$backup'" < "$router_script"
}

configure_router_dns() {
  local stage="/root/vpn-panel-smartdns-stage.$$.$RANDOM"
  if [[ -z "${BEZ_PANEL_NATIVE_OPENWRT_PACKAGE:-}" ]]; then
    sudo -n "$panel_dir/node_modules/.bin/tsx" "$panel_dir/src/cli/render-openwrt-smart-dns.ts" --output "$router_dns_rules" || return 1
  fi
  ssh -o BatchMode=yes "$router" "umask 077; mkdir '$stage'" || return 1
  scp -q "$router_dns_script" "$router_dns_pool_script" "$router_dns_rules" "$router:$stage/" || return 1
  # The EXIT trap preserves the installer status; cleanup must never turn a
  # failed installation into an SSH success.
  ssh -o BatchMode=yes "$router" \
    "set -eu; trap 'rc=\$?; trap - EXIT; rm -rf $stage; exit \$rc' EXIT; sh -n '$stage/configure-smart-dns.sh'; sh '$stage/configure-smart-dns.sh' --check '$haos_ip' '$router_ip' '$stage/$(basename "$router_dns_rules")' '$router_ip' '' '$public_edge_ip,$router_ip'; sh '$stage/configure-smart-dns.sh' '$haos_ip' '$router_ip' '$stage/$(basename "$router_dns_rules")' '$router_ip' '' '$public_edge_ip,$router_ip'; cp '$stage/configure-smart-dns.sh' /usr/sbin/vpn-panel-configure-smart-dns; chmod 0755 /usr/sbin/vpn-panel-configure-smart-dns" || return 1
}

dns_a_answers() {
  awk '/^Name:/ { answer = 1; next } answer && /^Address([[:space:]][0-9]+)?:/ { sub(/^Address([[:space:]][0-9]+)?:[[:space:]]*/, ""); sub(/[[:space:]].*$/, ""); if ($0 ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/) print }'
}

client_canary() {
  nslookup ya.ru "$router_ip" >/dev/null 2>&1 || return 1
  # The control-plane policy publishes the public alias as the local edge
  # profile, and the router redirects that address to the edge for LAN
  # clients, so the router DNS may answer with either the router address or
  # the alias. Both are valid answers for a LAN client.
  local chatgpt_answer direct_answer code
  chatgpt_answer="$(nslookup chatgpt.com "$router_ip" 2>/dev/null | dns_a_answers)" || return 1
  grep -Fxq "$router_ip" <<<"$chatgpt_answer" || grep -Fxq "$public_edge_ip" <<<"$chatgpt_answer" || return 1
  direct_answer="$(nslookup www.apple.com "$router_ip" 2>/dev/null | dns_a_answers)" || return 1
  [[ -n "$direct_answer" ]] || return 1
  ! grep -Fxq "$public_edge_ip" <<<"$direct_answer" || return 1
  code="$(curl --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' \
    --connect-timeout 3 --max-time 12 \
    --resolve chatgpt.com:443:"$router_ip" https://chatgpt.com/ 2>/dev/null || true)"
  case "$code" in 200|301|302|303|307|308|403) ;; *) return 1 ;; esac
  [[ "$(curl --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 12 https://www.apple.com/library/test/success.html 2>/dev/null || true)" = 200 ]] || return 1
  [[ "$(curl --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 12 https://account.minimax.io/ 2>/dev/null || true)" = 200 ]] || return 1
  [[ "$(curl -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 12 --proxy "http://$router_ip:3125" https://www.gstatic.com/generate_204 2>/dev/null || true)" = 204 ]] || return 1
  [[ "$(curl -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 12 --proxy "http://$router_ip:3126" https://www.gstatic.com/generate_204 2>/dev/null || true)" = 204 ]] || return 1
  [[ "$(curl -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 12 --proxy "http://$router_ip:3127" https://www.gstatic.com/generate_204 2>/dev/null || true)" = 204 ]] || return 1
  [[ "$(curl -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 12 --proxy "http://$router_ip:3128" https://www.gstatic.com/generate_204 2>/dev/null || true)" = 204 ]] || return 1
}

case "$action" in
  --check|--validate)
    remote_run "--public-alias-${action#--}"
    ;;
  --apply)
    if [[ -n "${BEZ_PANEL_NATIVE_OPENWRT_PACKAGE:-}" ]]; then
      render_packaged_router_dns "$router_dns_rules"
    fi
    remote_run --public-alias-check
    output="$(remote_run --public-alias-apply)"
    printf '%s\n' "$output"
    backup="$(sed -n 's/.* backup=\([^ ]*\)$/\1/p' <<< "$output" | tail -1)"
    if [[ -z "$backup" ]]; then
      echo "Router apply did not return a rollback path" >&2
      exit 1
    fi
    if ! configure_router_dns || ! client_canary; then
      echo "LAN canary failed; restoring $backup" >&2
      remote_run --rollback "$backup" >&2 || true
      exit 1
    fi
    echo "LAN canary OK: DNS $router_ip:53, public SmartDNS alias $public_edge_ip:443, world proxy $router_ip:3125, FI proxy $router_ip:3126, US proxy $router_ip:3127, DE proxy $router_ip:3128; rollback: $0 --rollback '$backup'"
    ;;
  --rollback)
    backup="${2:-}"
    [[ "$backup" == /root/vpn-panel-transparent-smart-edge/backups/* ]] || {
      echo "Usage: $0 --rollback /root/vpn-panel-transparent-smart-edge/backups/TIMESTAMP" >&2
      exit 2
    }
    remote_run --rollback "$backup"
    ;;
  *)
    echo "Usage: $0 [--check|--validate|--apply|--rollback BACKUP_DIR|--openwrt-render-preflight OUTPUT]" >&2
    exit 2
    ;;
esac
