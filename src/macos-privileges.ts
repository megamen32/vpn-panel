import { macosPackageRuntimeGuardShell, macosPrivilegedComponentGuardShell } from "./macos-package-runtime.js";
import { macosNetworkControlSwift } from "./macos-network-control.js";
import { nativeXrayHelperShell, nativeXrayPolicy } from "./macos-native-xray.js";
import { BEZ_CONTROL_DIRECT_CIDRS } from "./routing-rules.js";
import { nativeDnsHelperShell, nativeHostsPolicy, macosSmartDnsPreferences } from "./macos-smart-dns.js";

/** Ownership repair that only the package installer may run.
 *
 * Older packages installed the payload with the ownership of the installing
 * user, so the packaged runtime was untrusted and every client action failed
 * with "untrusted packaged runtime". The installer owns the payload it just
 * wrote, so it may restore root ownership and readable modes before the trust
 * gate runs. The privileged journal keeps its private modes and is never
 * touched here.
 */
export const macosPackageOwnershipRepairShell = `# The package installer owns this payload; restore root ownership and readable modes.
if [[ -d "$support" && ! -L "$support" ]]; then
  /usr/sbin/chown root:wheel "$support" || exit 1
fi
if [[ -d "$support/runtime" && ! -L "$support/runtime" ]]; then
  /usr/sbin/chown -Rh root:wheel "$support/runtime" || exit 1
  /usr/bin/find "$support/runtime" -type d -exec /bin/chmod 755 {} +
  /usr/bin/find "$support/runtime" -type f -perm -111 -exec /bin/chmod 755 {} +
  /usr/bin/find "$support/runtime" -type f ! -perm -111 -exec /bin/chmod 644 {} +
fi`;

/** An explicit one-time install, followed by fixed, passwordless helper actions. */
export function macosPrivilegeSetupShell(hostsScript: string, directAddresses: readonly string[], ownershipRepair = "# package ownership repair runs from the package installer only"): string {
  const setup = String.raw`setup_privileges() {
  need_macos
  [[ $(id -u) -ne 0 ]] || die "run bez setup-privileges as your macOS user"
  local login
  login="$(id -un)"
  [[ "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] || die "unsupported macOS account name"
  /usr/bin/sudo /bin/bash -s -- "$login" <<'BEZ_PRIVILEGE_SETUP'
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
login="$1"
[[ "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] && /usr/bin/id "$login" >/dev/null
proxy_uid="$(/usr/bin/id -u "$login")"
[[ "$proxy_uid" =~ ^[0-9]+$ && "$proxy_uid" -gt 0 ]] || exit 2
helper_dir=/Library/PrivilegedHelperTools
support="/Library/Application Support/BezVPN"
helper="$helper_dir/com.bezrabotnyi.bez"
# sudo's last matching rule wins. Load after the local admin rule in "user".
policy=/private/etc/sudoers.d/zz-bez-vpn
stage="$(mktemp -d /private/var/tmp/bez-privileges.XXXXXXXX)"
trap 'rm -rf "$stage"' EXIT

cat > "$stage/helper" <<'BEZ_HELPER'
#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
support="/Library/Application Support/BezVPN"
[[ $# -eq 1 && "$(id -u)" -eq 0 ]] || exit 2
__BEZ_PRIVILEGED_COMPONENT_GUARD__
case "$1" in
  proxy-capabilities|proxy-on|proxy-off)
    bez_privileged_component_trusted "$support/bez-network-control" ||
      { echo "bez: untrusted privileged proxy component" >&2; exit 1; }
    exec "$support/bez-network-control" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
esac
__BEZ_NATIVE_XRAY_HELPER__
__BEZ_NATIVE_DNS_HELPER__
case "$1" in
  check)
    bez_native_xray_trusted && bez_native_dns_trusted &&
      bez_privileged_component_trusted "$support/bez-network-control" ||
      { echo "bez: native privileged components are unavailable" >&2; exit 1; }
    exec "$support/runtime/bez-native-dns" check --owner-uid __BEZ_PROXY_UID__
    ;;
esac
exit 2

BEZ_HELPER
# Bind the installed helper to the verified login, never a caller-provided UID.
sed "s/__BEZ_PROXY_UID__/$proxy_uid/g" "$stage/helper" > "$stage/helper.bound"
mv "$stage/helper.bound" "$stage/helper"

cat > "$stage/native-policy.in" <<'BEZ_NATIVE_POLICY'
__NATIVE_XRAY_POLICY__
BEZ_NATIVE_POLICY
sed "s/__BEZ_NATIVE_UID__/$proxy_uid/" "$stage/native-policy.in" > "$stage/native-xray-policy.json"
cat > "$stage/native-hosts-policy.in" <<'BEZ_NATIVE_HOSTS_POLICY'
__NATIVE_HOSTS_POLICY__
BEZ_NATIVE_HOSTS_POLICY
sed "s/__BEZ_NATIVE_UID__/$proxy_uid/" "$stage/native-hosts-policy.in" > "$stage/native-hosts-policy.json"
[[ -x "$support/runtime/bez-native-xray" ]] || { echo "bez: требуется пакет с native Rust Xray broker" >&2; exit 1; }
[[ -x "$support/runtime/bez-native-dns" ]] || { echo "bez: требуется пакет с native Rust DNS controller" >&2; exit 1; }
cat > "$stage/smart-dns.swift" <<'BEZ_SMART_DNS_SWIFT'
__SMART_DNS_PREFERENCES__
BEZ_SMART_DNS_SWIFT
__BEZ_PACKAGE_OWNERSHIP_REPAIR__
__BEZ_PACKAGE_RUNTIME_GUARD__
# An older package may carry neither file. A partial/tampered new pair is
# rejected before installing any helper or sudo grant.
watchdog="$support/runtime/bez-canary-watchdog"
watchdog_receipt="$support/runtime/bez-canary-watchdog.sha256"
watchdog_approval="$support/native-watchdog-package-approved"
watchdog_sha=""
watchdog_approved=0
check_packaged_watchdog() {
  local asset="$1" receipt="$2" data
  [[ -f "$asset" && ! -L "$asset" && -x "$asset" && -f "$receipt" && ! -L "$receipt" ]] || return 1
  [[ "$(stat -f '%u:%Lp:%l' "$asset")" =~ ^0:755:1$ && "$(stat -f '%u:%Lp:%l' "$receipt")" =~ ^0:644:1$ ]] || return 1
  data="$(stat -f '%z' "$asset")" || return 1
  [[ "$data" =~ ^[0-9]{1,8}$ ]] && (( data > 0 && data <= 8388608 )) || return 1
  [[ "$(stat -f '%z' "$receipt")" == 65 ]] || return 1
  watchdog_sha="$(cat "$receipt")" || return 1
  [[ "$watchdog_sha" =~ ^[a-f0-9]{64}$ ]] || return 1
  [[ "$(shasum -a 256 "$asset" | awk 'NR==1 {print $1}')" == "$watchdog_sha" ]]
}
if [[ -e "$watchdog" || -L "$watchdog" || -e "$watchdog_receipt" || -L "$watchdog_receipt" ]]; then
  bez_package_runtime_trusted "$support/runtime" && check_packaged_watchdog "$watchdog" "$watchdog_receipt" ||
    { echo "bez: packaged watchdog identity verification failed" >&2; exit 1; }
fi
check_watchdog_approval() {
  local approval="$1" proxy_uid="$2" watchdog_sha="$3" approved_value
  [[ -n "$watchdog_sha" && -f "$approval" && ! -L "$approval" &&
     "$(stat -f '%u:%Lp:%l' "$approval")" =~ ^0:600:1$ &&
     "$(stat -f '%z' "$approval")" == "$(printf '%s:%s\n' "$proxy_uid" "$watchdog_sha" | wc -c | tr -d ' ')" ]] || return 1
  approved_value="$(cat "$approval")" || return 1
  [[ "$approved_value" == "$proxy_uid:$watchdog_sha" ]]
}
if [[ -e "$watchdog_approval" || -L "$watchdog_approval" ]]; then
  check_watchdog_approval "$watchdog_approval" "$proxy_uid" "$watchdog_sha" ||
    { echo "bez: watchdog package approval does not match installed owner and artifact" >&2; exit 1; }
  watchdog_approved=1
fi
# Network-effect grants require separate root approval of the staged policy,
# package bytes and normalized route scope for the exact installing UID.
# This never creates, rewrites, or infers any evidence or enablement record.
check_watchdog_effect_approval() {
  local approval="$1" routes="$2" enrollment="$3" staged="$4"
  local proxy_uid="$5" watchdog_sha="$6" package_approved="$7"
  local file policy_sha first approval_bytes routes_bytes enrollment_bytes uid_bytes
  [[ "$package_approved" == 1 && "$proxy_uid" =~ ^[0-9]{1,10}$ &&
     "$watchdog_sha" =~ ^[a-f0-9]{64}$ ]] || return 1
  for file in "$approval" "$routes" "$enrollment" "$staged"; do
    [[ -f "$file" && ! -L "$file" && "$(stat -f '%u:%Lp:%l' "$file")" == 0:600:1 ]] || return 1
  done
  approval_bytes="$(stat -f '%z' "$approval")" || return 1
  routes_bytes="$(stat -f '%z' "$routes")" || return 1
  enrollment_bytes="$(stat -f '%z' "$enrollment")" || return 1
  uid_bytes="$(printf '%s' "$proxy_uid" | wc -c | tr -d ' ')" || return 1
  [[ "$approval_bytes" == "$((227 + uid_bytes))" &&
     "$routes_bytes" == "$((92 + uid_bytes))" &&
     "$enrollment_bytes" == 34 ]] || return 1
  [[ "$(cat "$enrollment")" == 'bez.native-watchdog-enrollment.v1' ]] || return 1
  policy_sha="$(shasum -a 256 "$staged" | awk 'NR==1 {print $1}')" || return 1
  [[ "$policy_sha" =~ ^[a-f0-9]{64}$ ]] || return 1
  first="$(cat "$routes")" || return 1
  local scope
  scope="$(printf '%s\n' "$first" | awk -F: 'NR==2 {print $2}')" || return 1
  [[ "$scope" =~ ^[a-f0-9]{64}$ ]] || return 1
  cmp -s "$routes" <(printf 'bez.native-route-scope.v1\n%s:%s\n' "$proxy_uid" "$scope") &&
    cmp -s "$approval" <(printf 'bez.native-watchdog-effects.v1\n%s:%s:%s:%s\n' "$proxy_uid" "$watchdog_sha" "$policy_sha" "$scope")
}
watchdog_effects="$support/native-watchdog-effects.approved"
watchdog_effects_approved=0
if [[ -e "$watchdog_effects" || -L "$watchdog_effects" ]]; then
  check_watchdog_effect_approval "$watchdog_effects" "$support/native-watchdog-product-routes.approved" \
    "$support/native-watchdog-enrollment.enabled" "$stage/native-xray-policy.json" "$proxy_uid" "$watchdog_sha" "$watchdog_approved" ||
    { echo "bez: exact watchdog network-effect approval does not match" >&2; exit 1; }
  watchdog_effects_approved=1
fi
if [[ -e "$support/runtime" || -L "$support/runtime" ]]; then
  bez_package_runtime_trusted "$support/runtime" || { bez_package_runtime_diagnose "$support/runtime"; echo "bez: untrusted packaged runtime" >&2; exit 1; }
  [[ -x "$support/runtime/smart-dns-preferences" ]] || exit 1
  cmp -s "$stage/smart-dns.swift" "$support/runtime/smart-dns-preferences.swift" ||
    { echo "bez: требуется актуальный пакет Bez" >&2; exit 1; }
  install -m 755 "$support/runtime/smart-dns-preferences" "$stage/smart-dns-preferences"
else
  /usr/bin/swiftc -module-cache-path "$stage/swift-cache" "$stage/smart-dns.swift" -o "$stage/smart-dns-preferences"
fi

cat > "$stage/bez-network-control.swift" <<'BEZ_NETWORK_CONTROL_SWIFT'
__BEZ_NETWORK_CONTROL_SWIFT__
BEZ_NETWORK_CONTROL_SWIFT
if [[ -e "$support/runtime" || -L "$support/runtime" ]]; then
  bez_package_runtime_trusted "$support/runtime" || exit 1
  [[ -x "$support/runtime/bez-network-control" ]] || exit 1
  cmp -s "$stage/bez-network-control.swift" "$support/runtime/bez-network-control.swift" ||
    { echo "bez: требуется актуальный пакет Bez с восстановлением прокси" >&2; exit 1; }
  install -m 755 "$support/runtime/bez-network-control" "$stage/bez-network-control"
else
  /usr/bin/swiftc -module-cache-path "$stage/swift-cache" "$stage/bez-network-control.swift" -o "$stage/bez-network-control"
fi

cat > "$stage/hosts" <<'BEZ_MANAGED_HOSTS'
__HOSTS_SCRIPT__
BEZ_MANAGED_HOSTS
cat > "$stage/tun-template.json" <<'BEZ_TUN_CONFIG'
{
  "log": {"level": "warn", "timestamp": true},
  "inbounds": [{"type":"tun","tag":"tun-in","mtu":1500,"address":["172.19.0.1/30"],"auto_route":true,"route_exclude_address":__OS_EXCLUSIONS__,"strict_route":false,"stack":"system"}],
  "outbounds": [{"type":"socks","tag":"bez-xray","server":"127.0.0.1","server_port":__SOCKS_PORT__},{"type":"direct","tag":"direct"}],
  "route": {"rules":[
    {"inbound":["tun-in"],"action":"sniff"},
    {"process_name":["xray"],"outbound":"direct"},
    {"ip_cidr":__DIRECT_ADDRESSES__,"outbound":"direct"}
  ],"final":"bez-xray","auto_detect_interface":true}
}
BEZ_TUN_CONFIG
printf '%s ALL=(root) NOPASSWD: %s vpn-on, %s vpn-off, %s hosts-vpn2, %s hosts-vusa, %s hosts-fin, %s hosts-off, %s check\n' \
  "$login" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" > "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s hosts-confirm-vpn2, %s hosts-confirm-vusa, %s hosts-confirm-fin\n' "$login" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s native-check, %s native-fd\n' "$login" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-port-check, %s dns-guard-check, %s dns-on, %s dns-off\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s dns-service-on, %s dns-service-off, %s dns-sync-hosts, %s dns-health-config\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s proxy-capabilities, %s proxy-on, %s proxy-off\n' "$login" "$helper" "$helper" "$helper" >> "$stage/sudoers"
printf '%s ALL=(root) NOPASSWD: %s tailscale-smart-status, %s tailscale-smart-plan, %s tailscale-smart-apply, %s tailscale-smart-restore\n' "$login" "$helper" "$helper" "$helper" "$helper" >> "$stage/sudoers"
# Provision only these fixed proof operations for the explicitly approved
# installing UID. Do not install an activation marker or a guarded FD grant.
if [[ "$watchdog_approved" == 1 ]]; then
  printf '%s ALL=(root) NOPASSWD: %s native-watchdog-enroll, %s native-watchdog-readback, %s native-route-off-check\n' \
    "$login" "$helper" "$helper" "$helper" >> "$stage/sudoers"
fi
# The fixed native entrypoints still revalidate STOP and exact root receipt,
# route/DNS preimages, current generation and runtime policy at use.
if [[ "$watchdog_effects_approved" == 1 ]]; then
  printf '%s ALL=(root) NOPASSWD: %s native-watchdog-fd, %s dns-guarded-on\n' "$login" "$helper" "$helper" >> "$stage/sudoers"
fi
/usr/sbin/visudo -cf "$stage/sudoers"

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
install_root 0755 "$stage/smart-dns-preferences" "$support/smart-dns-preferences"
install_root 0755 "$stage/bez-network-control" "$support/bez-network-control"
install_root 0755 "$stage/helper" "$helper"
install_root 0440 "$stage/sudoers" "$policy"
"$helper" proxy-capabilities >/dev/null
BEZ_PRIVILEGE_SETUP
  # -k with -n ignores cached authentication: this must succeed solely via
  # the command-specific NOPASSWD policy installed above.
  for action in check native-check dns-guard-check proxy-capabilities; do
    /usr/bin/sudo -k -n "$PRIVILEGED_HELPER" "$action" || die "passwordless Bez helper check failed ($action); check the sudoers rule order"
  done
  echo "bez: системные команды настроены; повторный пароль для Smart DNS и VPN не требуется"
}
`;
  return setup.replaceAll("__BEZ_PACKAGE_RUNTIME_GUARD__", () => macosPackageRuntimeGuardShell)
    .replaceAll("__BEZ_PRIVILEGED_COMPONENT_GUARD__", () => macosPrivilegedComponentGuardShell)
    .replaceAll("__BEZ_PACKAGE_OWNERSHIP_REPAIR__", () => ownershipRepair)
    .replace("__BEZ_NETWORK_CONTROL_SWIFT__", () => macosNetworkControlSwift.trimEnd())
    .replace("__HOSTS_SCRIPT__", () => hostsScript.trimEnd())
    .replace("__SMART_DNS_PREFERENCES__", () => macosSmartDnsPreferences.trimEnd())
    .replace("__BEZ_NATIVE_XRAY_HELPER__", () => nativeXrayHelperShell.trimEnd())
    .replace("__BEZ_NATIVE_DNS_HELPER__", () => nativeDnsHelperShell.trimEnd())
    .replace("__NATIVE_XRAY_POLICY__", () => nativeXrayPolicy(directAddresses))
    .replace("__NATIVE_HOSTS_POLICY__", () => nativeHostsPolicy())
    .replace("__OS_EXCLUSIONS__", () => JSON.stringify(BEZ_CONTROL_DIRECT_CIDRS))
    .replace("__DIRECT_ADDRESSES__", () => JSON.stringify(directAddresses));
}


/** Exact root payload shared with the generic package postinstall.
 * The caller passes a verified console login as argv[1]; the payload also validates it.
 */
export function macosPrivilegeRootSetupShell(hostsScript: string, directAddresses: readonly string[]): string {
  const generated = macosPrivilegeSetupShell(hostsScript, directAddresses, macosPackageOwnershipRepairShell);
  const marker = "<<'BEZ_PRIVILEGE_SETUP'\n";
  const start = generated.indexOf(marker);
  const end = generated.indexOf("\nBEZ_PRIVILEGE_SETUP\n", start + marker.length);
  if (start < 0 || end < 0) throw new Error("Missing generated privilege setup payload");
  return '#!/bin/bash\nexport PATH=/usr/bin:/bin:/usr/sbin:/sbin\n[[ "$(id -u)" == 0 && $# == 1 ]] || exit 2\n[[ "$(id -u "$1")" -gt 0 ]] || exit 2\n' + generated.slice(start + marker.length, end) + "\n";
}
