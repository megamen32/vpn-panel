import { macosPackageRuntimeGuardShell } from "./macos-package-runtime.js";
import { nativeXrayHelperShell, nativeXrayPolicy } from "./macos-native-xray.js";
import { BEZ_CONTROL_DIRECT_CIDRS } from "./routing-rules.js";
import { nativeDnsHelperShell, nativeHostsPolicy } from "./macos-smart-dns.js";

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

/** REMOVE_AFTER(2027-12-31): the system services before 1.5.0 had the names of Bez.
 *
 * Each gets its new name in its own file, and what ran goes on under it. The one
 * that watches the others stops first and starts last. Cut off in between, a
 * service comes back with the next start of the computer. Expects `support`.
 */
export function macosEarlierDaemonsShell(tools = {
  daemons: "/Library/LaunchDaemons", launchctl: "/bin/launchctl", plutil: "/usr/bin/plutil",
}): string {
  return `ran=()
for name in smart-dns.health smart-dns vpn; do
  earlier="com.bezrabotnyi.bez-$name" now="com.bezrabotnyi.bezvpn-\${name/#vpn/tunnel}"
  plist="${tools.daemons}/$earlier.plist"
  [[ -f "$plist" && ! -L "$plist" ]] || continue
  if ${tools.launchctl} print "system/$earlier" >/dev/null 2>&1; then
    ran=("$now" \${ran[@]+"\${ran[@]}"})
    ${tools.launchctl} bootout "system/$earlier" || true
    for attempt in {1..50}; do
      ${tools.launchctl} print "system/$earlier" >/dev/null 2>&1 || break
      sleep 0.1
    done
  fi
  ${tools.plutil} -replace Label -string "$now" "$plist"
  if [[ "$(${tools.plutil} -extract ProgramArguments.0 raw -o - "$plist")" == "$support/runtime/bez-native-dns" ]]; then
    ${tools.plutil} -replace ProgramArguments.0 -string "$support/runtime/bezvpn-dns" "$plist"
  fi
  mv -f "$plist" "${tools.daemons}/$now.plist"
done
for now in \${ran[@]+"\${ran[@]}"}; do
  ${tools.launchctl} enable "system/$now" || true
  ${tools.launchctl} bootstrap system "${tools.daemons}/$now.plist" || echo "bez: $now starts with the computer" >&2
done`;
}

/** REMOVE_AFTER(2027-12-31): the helper and its rights before 1.5.0. A client that
 * could not become the new one still asks by the earlier name, so they go last,
 * and never with bezvpn-setup: the updater that has started it may be the earlier one.
 */
export function macosEarlierHelperRemovalShell(root = ""): string {
  return `/bin/rm -f '${root}/private/etc/sudoers.d/zz-bez-vpn' '${root}/Library/PrivilegedHelperTools/com.bezrabotnyi.bez'`;
}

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
__BEZ_NATIVE_XRAY_HELPER__
__BEZ_NATIVE_DNS_HELPER__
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
__NATIVE_XRAY_POLICY__
BEZ_NATIVE_POLICY
sed "s/__BEZ_NATIVE_UID__/$proxy_uid/" "$stage/native-policy.in" > "$stage/native-xray-policy.json"
cat > "$stage/native-hosts-policy.in" <<'BEZ_NATIVE_HOSTS_POLICY'
__NATIVE_HOSTS_POLICY__
BEZ_NATIVE_HOSTS_POLICY
sed "s/__BEZ_NATIVE_UID__/$proxy_uid/" "$stage/native-hosts-policy.in" > "$stage/native-hosts-policy.json"
[[ -x "$support/runtime/bezvpn-engine" ]] || { echo "bez: требуется пакет с native Rust Xray broker" >&2; exit 1; }
[[ -x "$support/runtime/bezvpn-dns" ]] || { echo "bez: требуется пакет с native Rust DNS controller" >&2; exit 1; }
__BEZ_PACKAGE_OWNERSHIP_REPAIR__
__BEZ_PACKAGE_RUNTIME_GUARD__
if [[ -e "$support/runtime" || -L "$support/runtime" ]]; then
  bez_package_runtime_trusted "$support/runtime" || { bez_package_runtime_diagnose "$support/runtime"; echo "bez: untrusted packaged runtime" >&2; exit 1; }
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
__BEZ_EARLIER_DAEMONS__
# REMOVE_AFTER(2027-12-31): the names of the programs before 1.5.0.
rm -f "$support/runtime/bez" "$support/runtime/bez-tray" "$support/runtime/bez-native-xray" "$support/runtime/bez-native-dns" "$support/runtime/bez-setup-root"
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
  return setup.replace("__BEZ_EARLIER_DAEMONS__", () => macosEarlierDaemonsShell())
    .replaceAll("__BEZ_PACKAGE_RUNTIME_GUARD__", () => macosPackageRuntimeGuardShell)
    .replaceAll("__BEZ_PACKAGE_OWNERSHIP_REPAIR__", () => ownershipRepair)
    .replace("__HOSTS_SCRIPT__", () => hostsScript.trimEnd())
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
