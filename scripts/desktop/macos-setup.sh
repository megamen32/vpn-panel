#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ "$(/usr/bin/id -u)" == 0 ]] || { echo "Bez package postinstall requires root" >&2; exit 1; }
console_user="$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null || true)"
case "$console_user" in ""|root|loginwindow) echo "Bez: no logged-in user; privileged setup skipped"; exit 0 ;; esac
console_uid="$(/usr/bin/id -u "$console_user" 2>/dev/null || true)"
if [[ ! "$console_uid" =~ ^[0-9]+$ ]] || [[ "$console_uid" -lt 500 ]]; then
  echo "Bez: no eligible console user; privileged setup skipped"
  exit 0
fi
/bin/bash -s -- "$console_user" <<'BEZ_PACKAGE_PRIVILEGES'
#!/bin/bash
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ "$(id -u)" == 0 && $# == 1 ]] || exit 2
[[ "$(id -u "$1")" -gt 0 ]] || exit 2
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
login="$1"
[[ "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] && /usr/bin/id "$login" >/dev/null
proxy_uid="$(/usr/bin/id -u "$login")"
[[ "$proxy_uid" =~ ^[0-9]+$ && "$proxy_uid" -gt 0 ]] || exit 2
helper_dir=/Library/PrivilegedHelperTools
support="/Library/Application Support/BezVPN"
helper="$helper_dir/com.bezrabotnyi.bezvpn"
# sudo's last matching rule wins. Load after the local admin rule in "user".
policy=/private/etc/sudoers.d/zz-bezvpn
stage="$(mktemp -d /private/var/tmp/bez-privileges.XXXXXXXX)"
trap 'rm -rf "$stage"' EXIT

cat > "$stage/helper" <<'BEZ_HELPER'
#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
support="/Library/Application Support/BezVPN"
[[ $# -eq 1 && "$(id -u)" -eq 0 ]] || exit 2
bez_native_xray_trusted() (
  local path metadata uid mode
  for path in /Library "/Library/Application Support" "$support" "$support/runtime"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  for path in "$support/runtime/bezvpn-engine" "$support/native-xray-policy.json"; do
    [[ -f "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  [[ -x "$support/runtime/bezvpn-engine" ]]
)
case "$1" in
  native-check|native-fd|renewal-check|renewal-back|renewal-done|renew)
    bez_native_xray_trusted || { echo "bez: untrusted native Xray broker" >&2; exit 1; }
    if [[ "$1" == native-check ]]; then
      exec "$support/runtime/bezvpn-engine" check --owner-uid __BEZ_PROXY_UID__
    fi
    # The package replaces itself, this helper and the rights below, but only
    # with a version that BezVPN has signed.
    if [[ "$1" == renew* ]]; then
      exec "$support/runtime/bezvpn-engine" "$1" --owner-uid __BEZ_PROXY_UID__
    fi
    exec "$support/runtime/bezvpn-engine" lend --owner-uid __BEZ_PROXY_UID__
    ;;
esac
bez_native_dns_trusted() (
  local path metadata uid mode
  for path in /Library "/Library/Application Support" "$support" "$support/runtime"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  path="$support/runtime/bezvpn-dns"
  [[ -f "$path" && ! -L "$path" && -x "$path" ]] || return 1
  metadata="$(stat -f '%u:%Lp' "$path")" || return 1
  IFS=: read -r uid mode <<< "$metadata"
  [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 0022) == 0 ))
)
case "$1" in
  tailscale-smart-status|tailscale-smart-plan|tailscale-smart-apply|tailscale-smart-restore)
    bez_native_dns_trusted || { echo "bez: untrusted native Tailscale Smart controller" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  proxy-capabilities|proxy-on|proxy-off)
    bez_native_dns_trusted || { echo "bez: untrusted native proxy controller" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  vpn-on|vpn-off)
    bez_native_dns_trusted || { echo "bez: untrusted native VPN controller" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  hosts-vpn2|hosts-vusa|hosts-fin|hosts-off|hosts-confirm-vpn2|hosts-confirm-vusa|hosts-confirm-fin)
    bez_native_dns_trusted || { echo "bez: untrusted native hosts controller" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  dns-port-check|dns-guard-check)
    bez_native_dns_trusted || { echo "bez: untrusted native DNS controller" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" check --owner-uid __BEZ_PROXY_UID__
    ;;
  dns-on|dns-off|dns-service-on|dns-service-off|dns-sync-hosts|dns-health-config|dns-voice)
    bez_native_dns_trusted || { echo "bez: untrusted native DNS controller" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" "${1#dns-}" --owner-uid __BEZ_PROXY_UID__
    ;;
esac
case "$1" in
  check)
    bez_native_xray_trusted && bez_native_dns_trusted ||
      { echo "bez: native privileged components are unavailable" >&2; exit 1; }
    exec "$support/runtime/bezvpn-dns" check --owner-uid __BEZ_PROXY_UID__
    ;;
esac
exit 2

BEZ_HELPER
# Bind the installed helper to the verified login, never a caller-provided UID.
sed "s/__BEZ_PROXY_UID__/$proxy_uid/g" "$stage/helper" > "$stage/helper.bound"
mv "$stage/helper.bound" "$stage/helper"

cat > "$stage/native-policy.in" <<'BEZ_NATIVE_POLICY'
{"schema":"bez.native-xray-policy.v1","ownerUid":__BEZ_NATIVE_UID__,"bypassCidrs":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","224.0.0.0/4","255.255.255.255/32","::1/128","fe80::/10","192.0.2.15/32","192.0.2.10/32","192.0.2.16/32"]}
BEZ_NATIVE_POLICY
sed "s/__BEZ_NATIVE_UID__/$proxy_uid/" "$stage/native-policy.in" > "$stage/native-xray-policy.json"
cat > "$stage/native-hosts-policy.in" <<'BEZ_NATIVE_HOSTS_POLICY'
{"schema":"bez.native-hosts-policy.v1","ownerUid":__BEZ_NATIVE_UID__,"edges":{}}
BEZ_NATIVE_HOSTS_POLICY
sed "s/__BEZ_NATIVE_UID__/$proxy_uid/" "$stage/native-hosts-policy.in" > "$stage/native-hosts-policy.json"
[[ -x "$support/runtime/bezvpn-engine" ]] || { echo "bez: требуется пакет с native Rust Xray broker" >&2; exit 1; }
[[ -x "$support/runtime/bezvpn-dns" ]] || { echo "bez: требуется пакет с native Rust DNS controller" >&2; exit 1; }
# The package installer owns this payload; restore root ownership and readable modes.
if [[ -d "$support" && ! -L "$support" ]]; then
  /usr/sbin/chown root:wheel "$support" || exit 1
fi
if [[ -d "$support/runtime" && ! -L "$support/runtime" ]]; then
  /usr/sbin/chown -Rh root:wheel "$support/runtime" || exit 1
  /usr/bin/find "$support/runtime" -type d -exec /bin/chmod 755 {} +
  /usr/bin/find "$support/runtime" -type f -perm -111 -exec /bin/chmod 755 {} +
  /usr/bin/find "$support/runtime" -type f ! -perm -111 -exec /bin/chmod 644 {} +
fi
bez_runtime_entry_trusted() {
  local root="$1" current="$2" parent target hops=0
  while :; do
    if ! parent="$(cd -P -- "$(dirname "$current")" 2>/dev/null && pwd -P)"; then
      # The parent directory is not traversable by the current user, so the
      # entry cannot be modified by the user either. Keep the link when it
      # stays inside the package.
      case "$current" in "$root"/*) return 0 ;; *) return 1 ;; esac
    fi
    current="$parent/$(basename "$current")"
    case "$current" in "$root"/*) ;; *) return 1 ;; esac
    if [[ ! -L "$current" ]]; then [[ -e "$current" ]]; return; fi
    hops=$((hops + 1))
    (( hops <= 40 )) || return 1
    target="$(readlink "$current")" || return 1
    if [[ "$target" == /* ]]; then current="$target"; else current="$parent/$target"; fi
  done
}
bez_package_runtime_trusted() (
  local root="$1" package path metadata uid mode bad link
  package="$(dirname "$root")"
  for path in /Library "/Library/Application Support" "$package" "$root"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  # A root owned private directory such as the python bytecode cache cannot be
  # traversed by the desktop user and cannot be modified by the user either.
  # A traversal error must not reject the package, but every readable entry
  # must still be root owned and free of group or other write access.
  bad="$(find -P "$root" \( ! -user 0 -o \( ! -type l \( -perm -020 -o -perm -002 \) \) -o \( ! -type d ! -type f ! -type l \) \) -print -quit 2>/dev/null || true)"
  [[ -z "$bad" ]] || return 1
  while IFS= read -r -d '' link; do
    bez_runtime_entry_trusted "$root" "$link" || return 1
  done < <(find -P "$root" -type l -print0 2>/dev/null || true)
)
# A rejected package must name the exact defect, otherwise every action of the
# client fails with one opaque line and the user cannot repair it.
bez_package_runtime_diagnose() {
  local root="$1" bad path
  echo "bez: untrusted packaged runtime: $root must be root-owned, must not be writable by group or others, and must stay readable by the desktop user" >&2
  bad="$(find -P "$root" ! -user 0 -print -quit 2>/dev/null || true)"
  if [[ -n "$bad" ]]; then echo "bez: объект пакета принадлежит не root: $bad" >&2; fi
  bad="$(find -P "$root" -perm -020 -print -quit 2>/dev/null || true)"
  if [[ -n "$bad" ]]; then echo "bez: объект пакета доступен на запись группе: $bad" >&2; fi
  bad="$(find -P "$root" -perm -002 -print -quit 2>/dev/null || true)"
  if [[ -n "$bad" ]]; then echo "bez: объект пакета доступен на запись всем: $bad" >&2; fi
  for path in "$root" "$(dirname "$root")"; do
    [[ -r "$path" ]] || echo "bez: каталог недоступен текущему пользователю: $path" >&2
  done
  echo "bez: переустановите пакет Bez — установщик восстанавливает права пакета; вручную: sudo chown -R root:wheel '/Library/Application Support/BezVPN' && sudo chmod -R a+rX '/Library/Application Support/BezVPN/runtime'" >&2
}

if [[ -e "$support/runtime" || -L "$support/runtime" ]]; then
  bez_package_runtime_trusted "$support/runtime" || { bez_package_runtime_diagnose "$support/runtime"; echo "bez: untrusted packaged runtime" >&2; exit 1; }
fi

cat > "$stage/hosts" <<'BEZ_MANAGED_HOSTS'
#!/bin/bash
set -euo pipefail

# Manages /etc/hosts entries that route OpenAI/Claude traffic through the
# vpn2 SNI edge (smart-edge). Idempotent; supports --remove.
if [[ "$(uname -s)" != Darwin ]]; then echo "macOS only" >&2; exit 1; fi
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

VPN2_IP=""
VUSA_IP=""
FIN_IP=""
BEGIN="# >>> bez vpn2 sni hosts >>>"
END="# <<< bez vpn2 sni hosts <<<"
MANAGED_DOMAINS="openai.com www.openai.com chatgpt.com www.chatgpt.com api.openai.com auth.openai.com platform.openai.com status.openai.com help.openai.com claude.ai www.claude.ai claude.com anthropic.com www.anthropic.com console.anthropic.com platform.claude.com api.anthropic.com statsig.anthropic.com s-cdn.anthropic.com assets-proxy.anthropic.com a.claude.ai status.anthropic.com"

flush_dns() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; }

remove_block() {
  # Safely handle an orphan first marker without swallowing localhost entries.
  awk -v begin="$BEGIN" -v end="$END" '
    $0 == begin {
      if (inside) for (i = 1; i <= n; i++) print saved[i]
      delete saved; n = 0; inside = 1; next
    }
    $0 == end {
      if (inside) { inside = 0; delete saved; n = 0; next }
    }
    inside { saved[++n] = $0; next }
    { print }
    END { if (inside) for (i = 1; i <= n; i++) print saved[i] }
  ' /etc/hosts
}

# Entries outside BEZ markers belong to their owners (including legacy
# manual overrides). Preserve them; only rewrite the explicitly managed block.
drop_managed_lines() {
  cat
}

apply_candidate() {
  # A damaged or duplicated marker must never erase localhost.
  if ! awk '$1 == "127.0.0.1" && $2 == "localhost" { valid=1 } END { exit !valid }' /etc/hosts.bez-new; then
    echo "bez-hosts: refusing candidate without localhost" >&2
    return 1
  fi
  if cmp -s /etc/hosts /etc/hosts.bez-new; then
    return 0
  fi
  cp /etc/hosts "/etc/hosts.bak.bez-$(date +%Y%m%d%H%M%S)"
  ls -t /etc/hosts.bak.bez-* 2>/dev/null | tail -n +6 | xargs rm -f 2>/dev/null || true
  cat /etc/hosts.bez-new > /etc/hosts
  chmod 644 /etc/hosts
  flush_dns
}

TARGET="${1:-vpn2}"
ACCEPT_UNVERIFIED=0
if [[ "${2:-}" == --accept-unverified && "$TARGET" =~ ^(vpn2|vusa|fin)$ ]]; then
  ACCEPT_UNVERIFIED=1
elif [[ $# -gt 1 ]]; then
  exit 2
fi
snapshot="/Library/Application Support/BezVPN/smart-dns-hosts"
if [[ "$TARGET" == suspend ]]; then
  if [[ ! -e "$snapshot" ]]; then
    awk -v begin="$BEGIN" -v end="$END" '
      $0 == begin { collecting=1; n=0 }
      collecting { block[++n]=$0 }
      collecting && $0 == end { for(i=1;i<=n;i++) print block[i]; exit }
    ' /etc/hosts > "$snapshot"
  fi
  TARGET=off
elif [[ "$TARGET" == resume ]]; then
  if [[ -s "$snapshot" ]] && ! grep -Fxq "$BEGIN" /etc/hosts; then
    { cat /etc/hosts; if [[ -n "$(tail -c 1 /etc/hosts)" ]]; then printf '\n'; fi; cat "$snapshot"; } > /etc/hosts.bez-new
    apply_candidate
    rm -f /etc/hosts.bez-new
  fi
  rm -f "$snapshot"
  exit 0
fi
# The installed native controller resolves the selected address from the
# current subscription. Keep this legacy entry point as a compatibility wrapper.
SUPPORT="/Library/Application Support/BezVPN"
if [[ -x "$SUPPORT/runtime/bezvpn-dns" ]]; then
  owner_uid="$(sed -n 's/.*"ownerUid":\([0-9][0-9]*\).*/\1/p' "$SUPPORT/native-hosts-policy.json" | head -n 1)"
  [[ "$owner_uid" =~ ^[1-9][0-9]*$ ]] || { echo "bez-hosts: native owner is not configured" >&2; exit 1; }
  case "$TARGET" in vpn2|vusa|fin|off)
    exec "$SUPPORT/runtime/bezvpn-dns" "hosts-$TARGET" --owner-uid "$owner_uid"
    ;;
  esac
fi
if [[ "$TARGET" == "--remove" || "$TARGET" == "off" ]]; then
  { remove_block | drop_managed_lines; } > /etc/hosts.bez-new
  apply_candidate
  rm -f /etc/hosts.bez-new
  echo "bez-hosts: removed vpn2 SNI entries for OpenAI/Claude"
  exit 0
fi
case "$TARGET" in vpn2) EDGE_IP="$VPN2_IP";; vusa) EDGE_IP="$VUSA_IP";; fin) EDGE_IP="$FIN_IP";; *) echo "usage: bez-hosts [vpn2|vusa|fin|off]" >&2; exit 2;; esac

# ICMP may be filtered on working VPS nodes. Verify the actual HTTPS service
# at the pinned IPv4 address and SNI, without trusting DNS or a local proxy.
edge_https_reachable() {
  local ip="$1" status code=0
  if ! ping -n -c 1 -W 1200 "$ip" >/dev/null 2>&1; then
    echo "bez-hosts: ICMP filtered for $ip; checking HTTPS/TLS" >&2
  fi
  status="$(curl -4 --noproxy '*' --silent --show-error --connect-timeout 4 --max-time 9     --resolve "chatgpt.com:443:$ip" --output /dev/null --write-out '%{http_code}'     'https://chatgpt.com/robots.txt' 2>/dev/null)" || code=$?
  case "$code" in 51|58|59|60|77|83|90|91) return 2 ;; 0) ;; *) return 1 ;; esac
  case "$status" in 2??|3??) return 0 ;; *) return 1 ;; esac
}
probe_code=0
edge_https_reachable "$EDGE_IP" || probe_code=$?
if (( probe_code == 2 )); then
  echo "bez-hosts: TLS certificate verification failed; /etc/hosts unchanged" >&2
  exit 1
fi
if (( probe_code != 0 )); then
  if (( ! ACCEPT_UNVERIFIED )); then
    echo "BEZ_CONFIRM_HOSTS_UNVERIFIED: Проверка HTTPS для $TARGET ($EDGE_IP) не прошла. Записи hosts пока не изменены." >&2
    exit 75
  fi
  echo "bez-hosts: warning: applying explicitly confirmed target $TARGET without successful HTTPS verification" >&2
fi

{
  remove_block | drop_managed_lines
  echo "$BEGIN"
  echo "# OpenAI/Claude via $TARGET Xray SNI edge"
  printf '%s\t%s\n' "$EDGE_IP" 'openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'www.openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'chatgpt.com'
  printf '%s\t%s\n' "$EDGE_IP" 'www.chatgpt.com'
  printf '%s\t%s\n' "$EDGE_IP" 'api.openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'auth.openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'platform.openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'status.openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'help.openai.com'
  printf '%s\t%s\n' "$EDGE_IP" 'claude.ai'
  printf '%s\t%s\n' "$EDGE_IP" 'www.claude.ai'
  printf '%s\t%s\n' "$EDGE_IP" 'claude.com'
  printf '%s\t%s\n' "$EDGE_IP" 'anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 'www.anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 'console.anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 'platform.claude.com'
  printf '%s\t%s\n' "$EDGE_IP" 'api.anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 'statsig.anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 's-cdn.anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 'assets-proxy.anthropic.com'
  printf '%s\t%s\n' "$EDGE_IP" 'a.claude.ai'
  printf '%s\t%s\n' "$EDGE_IP" 'status.anthropic.com'
  # IPv4-mapped IPv6 addresses prevent direct public AAAA from bypassing
  # the pinned SNI edge (only for these explicitly managed domains).
  echo "# IPv4-mapped IPv6 follows selected SNI edge"
  for host in $MANAGED_DOMAINS; do
    printf '::ffff:%s\t%s\n' "$EDGE_IP" "$host"
  done
  echo "$END"
} > /etc/hosts.bez-new

apply_candidate
rm -f /etc/hosts.bez-new

resolved="$(dscacheutil -q host -a name chatgpt.com | awk '/ip_address/ { print $2; exit }')"
if [[ "$resolved" == "$EDGE_IP" ]]; then
  echo "bez-hosts: chatgpt.com -> $EDGE_IP OK (OpenAI/Claude now exit via $TARGET)"
else
  echo "bez-hosts: warning: chatgpt.com resolved to '$resolved' (DNS cache may lag)" >&2
fi
BEZ_MANAGED_HOSTS
cat > "$stage/tun-template.json" <<'BEZ_TUN_CONFIG'
{
  "log": {"level": "warn", "timestamp": true},
  "inbounds": [{"type":"tun","tag":"tun-in","mtu":1500,"address":["172.19.0.1/30"],"auto_route":true,"route_exclude_address":[],"strict_route":false,"stack":"system"}],
  "outbounds": [{"type":"socks","tag":"bez-xray","server":"127.0.0.1","server_port":__SOCKS_PORT__},{"type":"direct","tag":"direct"}],
  "route": {"rules":[
    {"inbound":["tun-in"],"action":"sniff"},
    {"process_name":["xray"],"outbound":"direct"},
    {"ip_cidr":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","224.0.0.0/4","255.255.255.255/32","::1/128","fe80::/10","192.0.2.15/32","192.0.2.10/32","192.0.2.16/32"],"outbound":"direct"}
  ],"final":"bez-xray","auto_detect_interface":true}
}
BEZ_TUN_CONFIG
printf '%s ALL=(root) NOPASSWD: %s vpn-on, %s vpn-off, %s hosts-vpn2, %s hosts-vusa, %s hosts-fin, %s hosts-off, %s check\n' \
  "$login" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" > "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s hosts-confirm-vpn2, %s hosts-confirm-vusa, %s hosts-confirm-fin\n' "$login" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s native-check, %s native-fd, %s renewal-check, %s renew, %s renewal-back, %s renewal-done\n' "$login" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-voice\n' "$login" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-port-check, %s dns-guard-check, %s dns-on, %s dns-off\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-service-on, %s dns-service-off, %s dns-sync-hosts, %s dns-health-config\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s proxy-capabilities, %s proxy-on, %s proxy-off\n' "$login" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s tailscale-smart-status, %s tailscale-smart-plan, %s tailscale-smart-apply, %s tailscale-smart-restore\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
/usr/sbin/visudo -cf "$stage/sudoers"

# REMOVE_AFTER(2027-06-30): stage and validate the legacy full VPN engine for
# rollback on Macs migrating from 1.5.x. Native Xray does not use this engine.
version=1.13.14
case "$(uname -m)" in
  arm64) arch=arm64; expected=73e8967b0fc08e17bce4263ca56ebc394822401a16497a1c4e02316c888202ab ;;
  x86_64) arch=amd64; expected=5245d645e847f90bb708da74bc020ae078c28489690756419685c04f56b4e3bb ;;
  *) exit 2 ;;
esac
for dir in /Library "/Library/Application Support" "$helper_dir" "$support" /private /private/etc /private/etc/sudoers.d; do
  [[ ! -L "$dir" ]] || exit 1
  if [[ ! -d "$dir" ]]; then install -d -o root -g wheel -m 755 "$dir"; fi
  metadata="$(stat -f '%u:%Lp' "$dir")" || exit 1
  IFS=: read -r directory_uid directory_mode <<< "$metadata"
  [[ "$directory_uid" == 0 && "$directory_mode" =~ ^[0-7]{3,4}$ ]] || exit 1
  (( (8#$directory_mode & 0022) == 0 )) || exit 1
done
# The journal is root-owned and never reconstructed from a user's application data.
for dir in "$support/proxy-state" "$support/proxy-state/$proxy_uid" "$support/tailscale-smart" "$support/tailscale-smart/$proxy_uid"; do
  [[ ! -L "$dir" ]] || exit 1
  if [[ ! -e "$dir" ]]; then install -d -o root -g wheel -m 700 "$dir"; fi
  [[ -d "$dir" && "$(stat -f '%u:%Lp' "$dir")" == "0:700" ]] ||
    { echo "bez: untrusted privileged proxy journal directory" >&2; exit 1; }
done
if [[ -x "$support/runtime/sing-box" ]]; then
  bez_package_runtime_trusted "$support/runtime" || exit 1
  [[ "$("$support/runtime/sing-box" version | awk 'NR == 1 { print }')" == "sing-box version $version" ]] || exit 1
  cp "$support/runtime/sing-box" "$stage/sing-box"
elif [[ "$(stat -f '%u:%Lp' "$support")" == "0:755" &&
      -x "$support/sing-box" && ! -L "$support/sing-box" &&
      "$(stat -f '%u:%Lp' "$support/sing-box")" == "0:755" &&
      "$("$support/sing-box" version | awk 'NR == 1 { print }')" == "sing-box version $version" ]]; then
  echo "bez: using the installed sing-box $version"
else
  asset="sing-box-$version-darwin-$arch"
  curl -q -fsSL --connect-timeout 8 --max-time 90 "https://github.com/SagerNet/sing-box/releases/download/v$version/$asset.tar.gz" -o "$stage/sing-box.tgz"
  actual="$(shasum -a 256 "$stage/sing-box.tgz" | awk '{print $1}')"
  [[ "$actual" == "$expected" ]] || { echo "bez: sing-box SHA-256 verification failed" >&2; exit 1; }
  tar -xOzf "$stage/sing-box.tgz" "$asset/sing-box" > "$stage/sing-box"
  [[ -s "$stage/sing-box" ]]
fi
install_root() {
  local mode="$1" source="$2" target="$3" temporary
  [[ ! -L "$target" && ( ! -e "$target" || -f "$target" ) ]] ||
    { echo "bez: untrusted root component destination" >&2; return 1; }
  temporary="$(mktemp "$target.XXXXXXXX")" || return 1
  if ! install -o root -g wheel -m "$mode" "$source" "$temporary"; then
    rm -f "$temporary"
    return 1
  fi
  # Recheck after staging so mv cannot interpret a changed destination as a directory.
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    rm -f "$temporary"
    echo "bez: root component destination changed" >&2
    return 1
  fi
  if ! mv -f "$temporary" "$target"; then
    rm -f "$temporary"
    return 1
  fi
}
if [[ -f "$stage/sing-box" ]]; then install_root 0755 "$stage/sing-box" "$support/sing-box"; fi
install_root 0700 "$stage/hosts" "$support/hosts"
install_root 0644 "$stage/tun-template.json" "$support/tun-template.json"
install_root 0644 "$stage/native-xray-policy.json" "$support/native-xray-policy.json"
install_root 0644 "$stage/native-hosts-policy.json" "$support/native-hosts-policy.json"
install_root 0755 "$stage/helper" "$helper"
install_root 0440 "$stage/sudoers" "$policy"
# REMOVE_AFTER(2027-12-31): the earlier client asks the same of the earlier name,
# until the new one has taken its place.
if [[ -f "$helper_dir/com.bezrabotnyi.bez" && ! -L "$helper_dir/com.bezrabotnyi.bez" ]]; then
  install_root 0755 "$stage/helper" "$helper_dir/com.bezrabotnyi.bez"
fi
# REMOVE_AFTER(2027-12-31): the programs in Swift and the Python that packages
# before 1.5.0 left here; the installer of macOS does not take them away.
rm -f "$support/smart-dns-preferences" "$support/bez-network-control" \
  "$support/runtime/smart-dns-preferences" "$support/runtime/bez-network-control" "$support/runtime/network-services" "$support/runtime/"*.swift
rm -rf "$support/runtime/python"
ran=()
for name in smart-dns.health smart-dns vpn; do
  earlier="com.bezrabotnyi.bez-$name" now="com.bezrabotnyi.bezvpn-${name/#vpn/tunnel}"
  plist="/Library/LaunchDaemons/$earlier.plist"
  [[ -f "$plist" && ! -L "$plist" ]] || continue
  if /bin/launchctl print "system/$earlier" >/dev/null 2>&1; then
    ran=("$now" ${ran[@]+"${ran[@]}"})
    /bin/launchctl bootout "system/$earlier" || true
    for attempt in {1..50}; do
      /bin/launchctl print "system/$earlier" >/dev/null 2>&1 || break
      sleep 0.1
    done
  fi
  /usr/bin/plutil -replace Label -string "$now" "$plist"
  if [[ "$(/usr/bin/plutil -extract ProgramArguments.0 raw -o - "$plist")" == "$support/runtime/bez-native-dns" ]]; then
    /usr/bin/plutil -replace ProgramArguments.0 -string "$support/runtime/bezvpn-dns" "$plist"
  fi
  mv -f "$plist" "/Library/LaunchDaemons/$now.plist"
done
for now in ${ran[@]+"${ran[@]}"}; do
  /bin/launchctl enable "system/$now" || true
  /bin/launchctl bootstrap system "/Library/LaunchDaemons/$now.plist" || echo "bez: $now starts with the computer" >&2
done
# REMOVE_AFTER(2027-12-31): the names of the programs before 1.5.0.
rm -f "$support/runtime/bez" "$support/runtime/bez-tray" "$support/runtime/bez-native-xray" "$support/runtime/bez-native-dns" "$support/runtime/bez-setup-root"
"$helper" proxy-capabilities >/dev/null

BEZ_PACKAGE_PRIVILEGES
