#!/bin/bash
# Hosted test of the actual release builder and packaged postinstall, not an
# activation or rollback timing test. No test authorization is provisioned.
set -euo pipefail
umask 077
phase="host guards"
trap 'code=$?; if [[ "$code" != 0 ]]; then printf "package acceptance failed: %s (exit %s)\n" "$phase" "$code" >&2; fi' EXIT
[[ "$(uname -s)" == Darwin &&
   "${GITHUB_ACTIONS:-}" == true &&
   "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_REF:-}" == refs/heads/acceptance/macos-watchdog-package &&
   -n "${RUNNER_TEMP:-}" && "$#" == 1 && "$1" == "$RUNNER_TEMP/bez-watchdog-release" ]]
out="$1"
support="/Library/Application Support/BezVPN"
helper="/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"
policy="/private/etc/sudoers.d/zz-bez-vpn"
app="/Applications/Bez.app"
runtime="$support/runtime"
for f in "$support" "$helper" "$policy" "$app"; do [[ ! -e "$f" && ! -L "$f" ]]; done
if /usr/sbin/pkgutil --pkg-info com.bezrabotnyi.bez >/dev/null 2>&1; then
  echo "unexpected existing package receipt" >&2; exit 1
fi
[[ "$(/usr/bin/stat -f '%Su' /dev/console)" == "$(/usr/bin/id -un)" ]]
[[ "$(/usr/bin/id -u)" -ge 500 ]]
shopt -s nullglob
packages=("$out"/*/Bez-*-macos-*.pkg)
[[ "${#packages[@]}" == 1 ]]
pkg="${packages[0]}"
phase="expand exact package"
/usr/sbin/pkgutil --expand-full "$pkg" "$out/expanded"
payload="$out/expanded/Payload/Library/Application Support/BezVPN/runtime"
watchdog="$payload/bez-canary-watchdog"
sidecar="$payload/bez-canary-watchdog.sha256"
[[ -f "$watchdog" && ! -L "$watchdog" && -x "$watchdog" && -f "$sidecar" && ! -L "$sidecar" ]]
[[ "$(stat -f '%z' "$sidecar")" == 65 ]]
expected="$(cat "$sidecar")"
[[ "$expected" =~ ^[a-f0-9]{64}$ && "$(shasum -a 256 "$watchdog" | awk 'NR==1 {print $1}')" == "$expected" ]]
[[ "$(xcrun lipo -archs "$watchdog")" == "$(uname -m)" ]]
xcrun vtool -show-build "$watchdog" | awk '$1=="minos" && $2=="12.0"{found=1} END{exit !found}'
node --input-type=module - "$out/build.json" "$pkg" "$GITHUB_SHA" "$payload/runtime-manifest.json" <<'NODE'
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { createHash } from "node:crypto";
const [build,pkg,sha,manifest]=process.argv.slice(2);
const receipt=JSON.parse(readFileSync(build));
const bytes=readFileSync(pkg);
const runtime=JSON.parse(readFileSync(manifest));
assert.equal(receipt.file,basename(pkg));
assert.equal(receipt.sourceCommit,sha);
assert.equal(receipt.signing,"unsigned");
assert.equal(receipt.size,bytes.length);
assert.equal(receipt.sha256,createHash("sha256").update(bytes).digest("hex"));
assert.equal(runtime.schema,"bez.runtime.v1");
assert.equal(runtime.sourceCommit,sha);
assert.equal(runtime.platform,receipt.platform);
assert.deepEqual(Object.keys(runtime.artifacts).sort(),["bez","bez-native-dns","bez-native-xray","bez-tray"]);
NODE
phase="snapshot default network"
/usr/sbin/scutil --dns > "$out/dns.before"
(/sbin/route -n get default || true) > "$out/default.before" 2>&1
phase="run Apple installer and product postinstall"
sudo -n /usr/sbin/installer -pkg "$pkg" -target /
phase="verify installed watchdog ownership and bytes"
[[ "$(/usr/bin/stat -f '%Su:%Sg:%Lp:%l' "$runtime/bez-canary-watchdog")" == root:wheel:755:1 ]]
[[ "$(/usr/bin/stat -f '%Su:%Sg:%Lp:%l' "$runtime/bez-canary-watchdog.sha256")" == root:wheel:644:1 ]]
cmp -s "$watchdog" "$runtime/bez-canary-watchdog"
cmp -s "$sidecar" "$runtime/bez-canary-watchdog.sha256"
phase="verify absent approval markers"
for f in native-watchdog-package-approved native-watchdog-enrollment.enabled native-route-off-verification.enabled; do
  [[ ! -e "$support/$f" && ! -L "$support/$f" ]]
done
phase="verify installed command policy"
sudo -n /bin/cat "$policy" > "$out/installed-policy"
grep -Fq 'native-check' "$out/installed-policy"
if grep -Eq 'native-watchdog-(enroll|readback|fd)|native-route-off-check|dns-guarded-on' "$out/installed-policy"; then
  echo "watchdog commands unexpectedly granted by default" >&2; exit 1
fi
phase="invoke installed fixed native-check"
sudo -k -n "$helper" native-check >/dev/null
# GitHub runner's pre-existing administrative access allows invoking the
# exact installed helper to prove the native broker still rejects staging.
phase="invoke installed fixed enrollment without marker"
if sudo -n "$helper" native-watchdog-enroll > "$out/guard.log" 2>&1; then
  echo "package unexpectedly enabled watchdog enrollment" >&2; exit 1
fi
# Absent approval is rejected by trusted_metadata before reading its contents.
grep -Fq "missing trusted component: $support/native-watchdog-enrollment.enabled" "$out/guard.log"
phase="compare DNS and default route"
/usr/sbin/scutil --dns > "$out/dns.after"
(/sbin/route -n get default || true) > "$out/default.after" 2>&1
cmp -s "$out/dns.before" "$out/dns.after"
cmp -s "$out/default.before" "$out/default.after"
printf 'Native release package/postinstall verified: %s, watchdog %s, admission off, DNS/default route unchanged\n' "$(uname -m)" "$expected"
