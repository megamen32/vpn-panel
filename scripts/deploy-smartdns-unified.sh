#!/usr/bin/env bash
set -euo pipefail

if [[ "${ALLOW_LEGACY_SERVER100_SMARTDNS_ROLLBACK:-0}" != 1 ]]; then
  echo "This coupled server-100 LAN SmartDNS deploy is retired." >&2
  echo "Use scripts/deploy-haos-transparent-smart-edge.sh; set ALLOW_LEGACY_SERVER100_SMARTDNS_ROLLBACK=1 only for an explicit rollback." >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
panel_dir="$(cd "$script_dir/.." && pwd)"
source_host="${SMART_DNS_SOURCE_HOST:-vpnuser@10.77.0.40}"
source_config="${SMART_DNS_SOURCE_CONFIG:-}"
lan_smart_edge_ip="${LAN_SMART_EDGE_IP:-10.77.0.10}"
policy_file="${VPN_PANEL_SMART_DNS_POLICY:-/etc/vpn-panel/smart-dns-policy.json}"
dry_run=false

if [[ "${1:-}" == "--dry-run" ]]; then
  dry_run=true
fi

if [[ "${VPN_PANEL_INFRA_CONFIG+x}" ]]; then
  infrastructure_config="$VPN_PANEL_INFRA_CONFIG"
elif [[ -f "$panel_dir/private/infrastructure.json" ]]; then
  infrastructure_config="$panel_dir/private/infrastructure.json"
else
  infrastructure_config="$panel_dir/config/infrastructure.example.json"
fi
if [[ ! -r "$infrastructure_config" || ! -f "$infrastructure_config" ]]; then
  echo "ERROR: shared infrastructure configuration must be a readable JSON file" >&2
  exit 1
fi

# The renderer lays operator-only files over this relative path.
if [[ "${VPN_PANEL_SMARTDNS_STATIC_A+x}" ]]; then
  static_a_config="$VPN_PANEL_SMARTDNS_STATIC_A"
elif [[ -f "$panel_dir/private/smartdns-static-a.json" ]]; then
  static_a_config="$panel_dir/private/smartdns-static-a.json"
elif $dry_run; then
  static_a_config="$panel_dir/config/smartdns-static-a.example.json"
else
  echo "ERROR: set VPN_PANEL_SMARTDNS_STATIC_A or provide private/smartdns-static-a.json" >&2
  exit 1
fi
if [[ ! -f "$static_a_config" || ! -r "$static_a_config" ]]; then
  echo "ERROR: SmartDNS static A configuration must be a readable JSON file" >&2
  exit 1
fi

mkdir -p "$panel_dir/.tmp"
work_dir="$(mktemp -d "$panel_dir/.tmp/smartdns-deploy.XXXXXX")"
cleanup() {
  rm -rf "$work_dir"
}
trap cleanup EXIT

echo "Building unified SmartDNS..."
mkdir -p "$panel_dir/.tmp/go"
(cd "$panel_dir/scripts/smartdns-go" && GOTMPDIR="$panel_dir/.tmp/go" go test ./... && GOTMPDIR="$panel_dir/.tmp/go" CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$work_dir/smartdns" .)

if [[ -n "$source_config" ]]; then
  cp "$source_config" "$work_dir/source-config.json"
elif [[ -r /opt/smart-dns/config.json ]]; then
  # After the first cutover, server-100 is canonical. Falling back to the
  # retired server-44 config would silently revert later Smart Edge changes.
  cp /opt/smart-dns/config.json "$work_dir/source-config.json"
else
  scp -q -o BatchMode=yes -o ConnectTimeout=5 "$source_host:/opt/smart-dns/config.json" "$work_dir/source-config.json"
fi
chmod 0600 "$work_dir/source-config.json"
if [[ ! -r "$policy_file" ]]; then
  echo "ERROR: unified routing policy is not readable: $policy_file" >&2
  exit 1
fi

jq --slurpfile policy "$policy_file" --slurpfile infrastructure "$infrastructure_config" --slurpfile static_a "$static_a_config" --arg lan_smart_edge_ip "$lan_smart_edge_ip" '
  def valid_private_suffix:
    . as $name
    | ($name | length) > 0 and ($name | length) <= 253
      and ($name | split(".") | all(.[]; test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")))
      and (
        ($name | split(".")) as $labels
        | (($labels | length) == 4 and
            ($labels | all(.[]; if test("^(0|[1-9][0-9]{0,2})$") then tonumber <= 255 else false end)))
        | not
      );
  def normalize_private_suffixes:
    if type != "array" then error("privateDnsSuffixes must be an array")
    else reduce .[] as $item ([];
      if ($item | type) != "string" then error("privateDnsSuffixes entries must be DNS suffixes")
      else ($item | gsub("^\\s+|\\s+$"; "") | ltrimstr(".") | rtrimstr(".") | ascii_downcase) as $name
        | if ($name | valid_private_suffix | not) then error("invalid private DNS suffix")
          elif index($name) == null then . + [$name] else . end
      end)
    end;
  $static_a[0] as $static
  | if ($static_a | length) != 1 or ($static | type) != "object"
      or ($static.staticA | type) != "object"
      or (any($static.staticA[]; type != "array" or length == 0 or any(.[]; type != "string")))
      or ($static.staticAExclude | type) != "array"
      or (any($static.staticAExclude[]; type != "string"))
    then error("invalid SmartDNS static A configuration") else . end
  | .staticA = $static.staticA
  | .staticAExclude = $static.staticAExclude
  | $infrastructure[0] as $infra
  | if ($infrastructure | length) != 1 or ($infra | type) != "object" or $infra.version != 1
    then error("infrastructure version must be 1") else . end
  | (if ($infra | has("routing")) then $infra.routing else {} end) as $routing
  | if ($routing | type) != "object" then error("infrastructure routing must be an object") else . end
  | .privateDnsSuffixes = (
      (if ($routing | has("privateDnsSuffixes")) then $routing.privateDnsSuffixes
       elif has("privateDnsSuffixes") then .privateDnsSuffixes else [] end)
      | normalize_private_suffixes
    )
  | (.edgeProfiles.public // .smartEdge) as $public
  | if $public == null then error("missing public Smart Edge config") else . end
  | .dohListen = {host:"127.0.0.1", port:8053, profile:"public"}
  | .dotListen = {host:"127.0.0.1", port:8853, profile:"public"}
  | .loopbackDnsListen = {host:"127.0.0.1", port:53, profile:"local"}
  | .udpListen = {host:"10.77.0.11", port:53, profile:"local"}
  | .publicDnsListen = {host:"10.77.0.11", port:5354, profile:"public"}
  | .directDns = {host:"10.77.0.10", port:53, timeoutMs:1500}
  | .fallbackEnabled = true
  | .fallbackDns = {host:"1.1.1.1", port:853, timeoutMs:3000}
  | .tls = {certFile:"/opt/smart-dns/certs/fullchain.pem", keyFile:"/opt/smart-dns/certs/privkey.pem"}
  # The DNS proxy must not pin a single geography: port 3128 is the Germany
  # lane, and when the provider withdrew the German address (28.10.2026) every
  # proxied DoH upstream in smart-dns died with it. 3125 is the HAOS world
  # auto lane, which fails over between the surviving DE/US/FI transports.
  | .httpProxy.host = $lan_smart_edge_ip
  | .httpProxy.port = 3125
  # Whose rules this server follows (bez-panel-server follow-author) stays.
  | ((.sync.url // "") | [scan("[?&]author=([0-9A-Za-z-]+)")[0]] | first // "") as $author
  | .sync.url = "http://127.0.0.1:30139/api/internal/smart-dns/clients"
  | if $author != "" then .sync.url += "?author=" + $author else . end
  | .localDefaultRoute = "direct"
  | .rules = $policy[0].rules
  # It names the rules that were here before; the resolver counts its own.
  | del(.policyRevision)
  | del(.directDomains, .directSuffixes, .proxyDomains, .proxySuffixes, .localProxyDomains, .localProxySuffixes, .vusaProxyDomains, .vusaProxySuffixes, .hardDirectDomains, .hardDirectSuffixes)
  | .edgeProfiles = {
      public:$public,
      vusa:{enabled:true, ipv4:"192.0.2.10", ipv4s:["192.0.2.10"], ttl:60},
      local:{enabled:true, ipv4:$lan_smart_edge_ip, ipv4s:[$lan_smart_edge_ip], ttl:60}
    }
  | del(.smartEdge)
' "$work_dir/source-config.json" > "$work_dir/config.json"

jq -e --slurpfile static_a "$static_a_config" --arg lan_smart_edge_ip "$lan_smart_edge_ip" '
  .dohListen.profile == "public"
  and .dotListen.profile == "public"
  and .udpListen.profile == "local"
  and .udpListen.host == "10.77.0.11"
  and .loopbackDnsListen.profile == "local"
  and .loopbackDnsListen.port == 53
  and .loopbackDnsListen.host == "127.0.0.1"
  and .directDns.host == "10.77.0.10"
  and .directDns.port == 53
  and .fallbackEnabled == true
  and .fallbackDns.host == "1.1.1.1"
  and .fallbackDns.port == 853
  and .publicDnsListen.profile == "public"
  and .publicDnsListen.host == "10.77.0.11"
  and .publicDnsListen.port == 5354
  and .staticA == $static_a[0].staticA
  and .staticAExclude == $static_a[0].staticAExclude
  and .httpProxy.host == $lan_smart_edge_ip
  and .httpProxy.port == 3125
  and .edgeProfiles.local.ipv4 == $lan_smart_edge_ip
  and .edgeProfiles.vusa.ipv4 == "192.0.2.10"
  and (.sync.token | type == "string" and length > 0)
  and (.privateDnsSuffixes | type == "array" and all(.[]; type == "string"))
  and (.rules | type == "array")
  and (all(.rules[]; (.id | type == "string") and (.text | type == "string") and (.match == "exact" or .match == "suffix" or .match == "set") and (.through | type == "array") and (.conditions | type == "array")))
' "$work_dir/config.json" >/dev/null
sed "s|ExecStart=/usr/local/bin/smartdns|ExecStart=$work_dir/smartdns|" \
  "$panel_dir/scripts/smartdns-go/smart-dns.service" > "$work_dir/smart-dns.service"
if ! systemd-analyze verify "$work_dir/smart-dns.service" 2>"$work_dir/systemd-verify.log"; then
  # systemd-analyze loads every local unit and can fail on an unrelated broken
  # service. Only diagnostics for the unit being deployed should block this run.
  if grep -E '(^|/)smart-dns\.service:' "$work_dir/systemd-verify.log" >&2; then
    exit 1
  fi
fi

if $dry_run; then
  echo "Dry-run OK: binary, config migration and systemd unit validated."
  exit 0
fi

timestamp="$(date -u +%Y%m%d_%H%M%S)"
echo "Backing up current server-100 SmartDNS state with suffix $timestamp..."
sudo test ! -e /usr/local/bin/smartdns || sudo cp -a /usr/local/bin/smartdns "/usr/local/bin/smartdns.bak_$timestamp"
sudo test ! -e /opt/smart-dns/config.json || sudo cp -a /opt/smart-dns/config.json "/opt/smart-dns/config.json.bak_$timestamp"
sudo test ! -e /etc/systemd/system/smart-dns.service || sudo cp -a /etc/systemd/system/smart-dns.service "/etc/systemd/system/smart-dns.service.bak_$timestamp"

sudo install -d -m 0750 -o root -g vpnuser /opt/smart-dns
sudo install -m 0755 -o root -g root "$work_dir/smartdns" /usr/local/bin/smartdns
sudo install -m 0640 -o root -g vpnuser "$work_dir/config.json" /opt/smart-dns/config.json
sudo install -m 0644 -o root -g root "$panel_dir/scripts/smartdns-go/smart-dns.service" /etc/systemd/system/smart-dns.service
sudo install -m 0755 -o root -g root "$panel_dir/scripts/smartdns-go/renew-certs.sh" /etc/letsencrypt/renewal-hooks/deploy/vpn-panel-smartdns
if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q 'активен\|active'; then
  sudo install -d -m 0700 -o root -g root /etc/ufw/backups
  sudo cp -a /etc/ufw/user.rules "/etc/ufw/backups/user.rules.bak_$timestamp"
  sudo cp -a /etc/ufw/user6.rules "/etc/ufw/backups/user6.rules.bak_$timestamp"
  sudo ufw allow from 10.77.0.0/24 to 10.77.0.11 port 53 proto udp comment 'SmartDNS LAN UDP'
  sudo ufw allow from 10.77.0.0/24 to 10.77.0.11 port 53 proto tcp comment 'SmartDNS LAN TCP'
  sudo ufw allow to 10.77.0.11 port 5354 proto udp comment 'SmartDNS Public UDP'
  sudo ufw allow to 10.77.0.11 port 5354 proto tcp comment 'SmartDNS Public TCP'
fi
sudo systemctl daemon-reload
sudo "$panel_dir/scripts/smartdns-go/renew-certs.sh"
sudo systemctl enable --now smart-dns.service

sleep 2
systemctl is-active --quiet smart-dns.service
dig @10.77.0.11 instagram.com A +short +time=3 +tries=1 | grep -Fx "$lan_smart_edge_ip" >/dev/null
dig @10.77.0.11 chatgpt.com A +short +time=3 +tries=1 | grep -Fx "$lan_smart_edge_ip" >/dev/null
if dig @10.77.0.11 ya.ru A +short +time=3 +tries=1 | grep -Fx "$lan_smart_edge_ip" >/dev/null; then
  echo "ERROR: direct domain ya.ru was synthesized to the LAN edge" >&2
  exit 1
fi
# Check the configured exact answers over UDP and preserved suffix answers over TCP.
while IFS=$'\\t' read -r name ip transport; do
  dig @10.77.0.11 -p 5354 "$name" A "$transport" +short +time=3 +tries=1 | grep -Fx -- "$ip" >/dev/null
done < <(jq -r '
  (.staticA // {} | to_entries[] | .key as $name | .value[] | [$name, ., "+notcp"]),
  (.staticASuffix // {} | to_entries[] | .key as $suffix | .value[] | ["wildcard-canary." + $suffix, ., "+tcp"])
  | @tsv
' "$work_dir/config.json")

echo "Unified SmartDNS is active on server-100."
echo "Rollback assets use suffix: $timestamp"
echo "Rollback command: sudo cp -a /usr/local/bin/smartdns.bak_$timestamp /usr/local/bin/smartdns && sudo cp -a /opt/smart-dns/config.json.bak_$timestamp /opt/smart-dns/config.json && sudo cp -a /etc/systemd/system/smart-dns.service.bak_$timestamp /etc/systemd/system/smart-dns.service && sudo systemctl daemon-reload && sudo systemctl restart smart-dns.service"
