#!/bin/bash
set -euo pipefail
umask 077
[[ "$(uname -s)" == Darwin && "${GITHUB_ACTIONS:-}" == true &&
   "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_REF:-}" == refs/heads/acceptance/fleet-macos-package-upgrade &&
   -n "${RUNNER_TEMP:-}" && "$#" == 5 ]]
old_dir="$1"; old_sha="$2"; new_dir="$3"; new_sha="$4"; platform="$5"
case "$platform:$(uname -m)" in macos-x64:x86_64|macos-arm64:arm64) ;; *) exit 2 ;; esac
for sha in "$old_sha" "$new_sha"; do [[ "$sha" =~ ^[a-f0-9]{40}$ ]]; done
[[ "$old_sha" != "$new_sha" && "$old_dir" == "$RUNNER_TEMP/bez-upgrade-a" && "$new_dir" == "$RUNNER_TEMP/bez-upgrade-b" ]]
[[ "$(id -u)" -ge 500 && "$(/usr/bin/stat -f '%Su' /dev/console)" == "$(id -un)" ]]
/bin/launchctl print "gui/$(id -u)" >/dev/null
support="/Library/Application Support/BezVPN"
runtime="$support/runtime"
helper="/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"
app="/Applications/Bez.app"
state="$HOME/Library/Application Support/BezVPN"
policy="/private/etc/sudoers.d/zz-bez-vpn"
out="$RUNNER_TEMP/bez-upgrade-receipts"
mkdir "$out"
phase=preflight
trap 'rc=$?; [[ "$rc" == 0 ]] || printf "Mac package upgrade failed at %s (code %s)\n" "$phase" "$rc" >&2' EXIT
for path in "$support" "$helper" "$app" "$state" "$policy"; do [[ ! -e "$path" && ! -L "$path" ]]; done
if /usr/sbin/pkgutil --pkg-info com.bezrabotnyi.bez >/dev/null 2>&1; then exit 2; fi

capture_network() {
  local name="$1"
  /usr/sbin/scutil --dns > "$out/$name.dns"
  /sbin/route -n get default | grep -E '^[[:space:]]*(gateway|interface):' > "$out/$name.route"
}
install_and_verify() {
  local dir="$1" sha="$2" version="$3" phase_name="$4"
  local pkg="$dir/$version/Bez-$version-$platform.pkg"
  phase="$phase_name-verify"
  /usr/sbin/pkgutil --expand-full "$pkg" "$dir/expanded"
  node scripts/check-macos-package-evidence.mjs "$pkg" "$sha" "$platform" "$version" \
    "$dir/expanded/Payload/Library/Application Support/BezVPN/runtime" > "$out/$phase_name.package.json"
  phase="$phase_name-install"
  # Disposable CI provides explicit administrator approval via the native
  # installer. This is not a Gatekeeper bypass or a production signing proof.
  sudo -n /usr/sbin/installer -pkg "$pkg" -target /
  phase="$phase_name-postinstall"
  /usr/sbin/pkgutil --pkg-info-plist com.bezrabotnyi.bez > "$out/$phase_name.pkg-info.plist"
  [[ "$(/usr/libexec/PlistBuddy -c 'Print :pkg-version' "$out/$phase_name.pkg-info.plist")" == "$version" ]]
  [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")" == "$version" ]]
  [[ "$(/usr/bin/stat -f '%u' "$runtime/bez")" == 0 && "$(/usr/bin/stat -f '%u' "$helper")" == 0 ]]
  sudo -k -n "$helper" native-check >/dev/null
  node scripts/check-macos-package-evidence.mjs "$pkg" "$sha" "$platform" "$version" "$runtime" \
    > "$out/$phase_name.installed.json"
}
capture_network original
install_and_verify "$old_dir" "$old_sha" 1.4.2 baseline
mkdir -p "$state"
# Real user setting path, with no VPN session or test credentials.
printf '%s\n' 'enabled=0' > "$out/expected-auto-update"
cp -p "$out/expected-auto-update" "$state/auto-update"
install_and_verify "$new_dir" "$new_sha" 1.4.3 candidate
phase=verify-preservation
cmp -s "$state/auto-update" "$out/expected-auto-update"
capture_network after
cmp -s "$out/original.route" "$out/after.route"
cmp -s "$out/original.dns" "$out/after.dns"
printf '%s\n' "Explicitly approved Mac package upgrade passed: 1.4.2 ($old_sha) -> 1.4.3 ($new_sha) on $platform"
