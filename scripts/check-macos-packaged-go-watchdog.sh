#!/bin/bash
set -euo pipefail
umask 077
[[ "$(uname -s)" == Darwin && "${GITHUB_ACTIONS:-}" == true &&
   "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_REF:-}" == refs/heads/acceptance/macos-packaged-go-watchdog-intel &&
   -n "${RUNNER_TEMP:-}" ]]
[[ "$(uname -m)" == "$BEZ_PACKAGE_ARCH" ]]
[[ "$BEZ_PACKAGE_ARCH" == x86_64 && "$BEZ_PACKAGE_PLATFORM" == macos-x64 ]]
phase=preflight
trap 'rc=$?; [[ "$rc" == 0 ]] || printf "packaged Go native lab failed at %s (code %s)\n" "$phase" "$rc" >&2' EXIT
uid="$(id -u)"; login="$(id -un)"
[[ "$uid" -ge 500 && "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]]
support="/Library/Application Support/BezVPN"
runtime="$support/runtime"
helper=/Library/PrivilegedHelperTools/com.bezrabotnyi.bez
policy=/private/etc/sudoers.d/zz-bez-watchdog-packaged-lab
guard="$HOME/Library/Application Support/BezCanary"
app="$HOME/Library/Application Support/BezVPN"
case_dir="$guard/native-package-test"
lease="$guard/native-package-lease"

if [[ "${1:-}" == stage-fault ]]; then
  phase=actual-lab-generation
  [[ "$#" == 2 && "$2" == "$case_dir" && -d "$case_dir" && ! -L "$case_dir" ]]
  generation="$(sudo -n /usr/bin/shasum -a 256 "$support/native-watchdog-enrollment-$uid" | awk 'NR==1 {print $1}')"
  binary_sha="$(/usr/bin/shasum -a 256 "$runtime/bez-smart-dns-go" | awk 'NR==1 {print $1}')"
  config_sha="$(/usr/bin/shasum -a 256 "$support/native-watchdog-lab-resolver.json" | awk 'NR==1 {print $1}')"
  lease_id="$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["leaseId"])' "$lease/enrollment.json")"
  [[ "$lease_id" =~ ^[a-zA-Z0-9-]{10,64}$ ]]
  for value in "$generation" "$binary_sha" "$config_sha"; do [[ "$value" =~ ^[0-9a-f]{64}$ ]]; done
  printf 'bez.native-watchdog-lab-resolver.v1\n%s\n%s\n%s\n%s\n' "$uid" "$generation" "$binary_sha" "$config_sha" > "$case_dir/guarded-approved"
  printf 'bez.native-watchdog-lab-resolver-request.v1\n%s\n%s\n' "$uid" "$lease_id" > "$case_dir/guarded-watch"
  sudo -n /usr/bin/install -o root -g wheel -m 600 "$case_dir/guarded-approved" "$support/native-watchdog-lab-resolver.approved"
  sudo -n /usr/bin/install -o root -g wheel -m 644 "$case_dir/guarded-watch" "$support/native-watchdog-lab-resolver-request"
  location="$(sed -n '1p' "$case_dir/service")"; service="$(sed -n '2p' "$case_dir/service")"
  phase=actual-packaged-go-and-dns-before-fault
  for _ in {1..20}; do
    if [[ "$(sudo -n "$support/native-watchdog-lab-service" read "$location" "$service")" == guarded-dns-applied ]] &&
       [[ "$(/usr/bin/dig @127.0.0.1 -p 28153 +time=1 +tries=1 +short bez-smart-dns.invalid A)" == 127.0.0.1 ]]; then
      resolver_pid="$(sudo -n /usr/sbin/lsof -nP -t -iUDP:28153 | sort -u)"
      [[ "$resolver_pid" =~ ^[0-9]+$ ]]
      parent_pid="$(ps -o ppid= -p "$resolver_pid" | tr -d ' ')"
      watch_pid="$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["watchdogPID"])' "$lease/state.json")"
      [[ "$parent_pid" == "$watch_pid" && "$watch_pid" -gt 1 ]]
      [[ "$(ps -o comm= -p "$resolver_pid")" == "$runtime/bez-smart-dns-go" ]]
      printf '%s\n' "$generation" > "$case_dir/active-generation"
      exit 0
    fi
    sleep 0.3
  done
  exit 1
fi

[[ "${1:-}" == run && "$#" == 2 && "$2" == "$RUNNER_TEMP/bez-packaged-go" ]]
out="$2"
launch="$HOME/Library/LaunchAgents"
bin="$HOME/.local/bin"
cli="$bin/bez"; previous="$bin/fixture-previous"
web="$launch/com.bezrabotnyi.bez-web.plist"
for entry in "$support" "$helper" "$policy" "$guard" "$app" "$cli" "$previous" "$web" \
    "$launch/com.bezrabotnyi.bez-canary-watchdog.plist" "/Applications/Bez.app"; do
  [[ ! -e "$entry" && ! -L "$entry" ]]
done
[[ "$(/usr/bin/stat -f '%Su' /dev/console)" == "$login" ]]
/bin/launchctl print "gui/$uid" >/dev/null
phase=verify-and-install-real-pkg
shopt -s nullglob
packages=("$out"/*/Bez-*-"$BEZ_PACKAGE_PLATFORM"-go-dns-candidate.pkg)
[[ "${#packages[@]}" == 1 ]]
pkg="${packages[0]}"
/usr/sbin/pkgutil --expand-full "$pkg" "$out/expanded"
payload="$out/expanded/Payload/Library/Application Support/BezVPN/runtime"
node --input-type=module - "$out/build.json" "$pkg" "$GITHUB_SHA" "$payload" <<'NODE'
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, basename } from "node:path";
import { createHash } from "node:crypto";
const [build,pkg,sha,runtime]=process.argv.slice(2);
const digest=bytes=>createHash("sha256").update(bytes).digest("hex");
const receipt=JSON.parse(readFileSync(build));
assert.equal(receipt.file,basename(pkg));
assert.equal(receipt.sourceCommit,sha);
assert.equal(receipt.signing,"unsigned");
assert.equal(receipt.sha256,digest(readFileSync(pkg)));
const candidate=JSON.parse(readFileSync(join(runtime,"bez-smart-dns-go.candidate.json")));
const executable=readFileSync(join(runtime,"bez-smart-dns-go"));
assert.equal(candidate.sourceCommit,sha);
assert.equal(candidate.platform,process.env.BEZ_PACKAGE_PLATFORM);
assert.equal(candidate.runtimeAdmitted,false);
assert.equal(candidate.artifact.name,"bez-smart-dns-go");
assert.equal(candidate.artifact.bytes,executable.length);
assert.equal(candidate.artifact.sha256,digest(executable));
NODE
/usr/sbin/scutil --dns > "$out/default-dns-before"
/sbin/route -n get default | grep -E '^[[:space:]]*(gateway|interface):' > "$out/default-route-before"
sudo -n /usr/sbin/installer -pkg "$pkg" -target /
for f in bez-smart-dns-go bez-canary-watchdog bez-native-xray smart-dns-preferences; do cmp -s "$runtime/$f" "$payload/$f"; done
[[ ! -e "$support/native-watchdog-lab-resolver.approved" ]]
sudo -k -n "$helper" native-check >/dev/null
mkdir -p "$bin" "$launch"
mkdir "$guard" "$app" "$case_dir"
phase=prepare-disposable-service
xcrun swiftc -target "$(uname -m)-apple-macos12.0" scripts/desktop/MacPackagedGoLabService.swift -o "$case_dir/lab-service"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$case_dir/lab-service" "$support/native-watchdog-lab-service"
sudo -n "$support/native-watchdog-lab-service" create > "$case_dir/service"
location="$(sed -n '1p' "$case_dir/service")"; service="$(sed -n '2p' "$case_dir/service")"
[[ "$location" =~ ^[a-fA-F0-9-]{36}$ && "$service" =~ ^[a-fA-F0-9-]{36}$ ]]
cleanup() {
  local rc=$?
  set +e
  sudo -n "$support/native-watchdog-lab-service" remove "$location" "$service" >/dev/null 2>&1
  sudo -n /bin/rm -f "$policy"
  if [[ "$rc" != 0 ]]; then
    printf 'packaged Go native lab failed at %s (code %s)\n' "$phase" "$rc" >&2
  fi
}
trap cleanup EXIT
node scripts/render-macos-packaged-go-lab.mjs render "$case_dir"
bash -n "$case_dir/candidate"
/usr/bin/python3 -I - "$case_dir" "$uid" <<'PY'
import ipaddress,json,pathlib,sys
d=pathlib.Path(sys.argv[1])
r=list(ipaddress.ip_network("0.0.0.0/0").address_exclude(ipaddress.ip_network("198.18.254.249/32")))
d.joinpath("route-policy").write_text(json.dumps({"schema":"bez.native-xray-policy.v1","ownerUid":int(sys.argv[2]),"bypassCidrs":[str(x) for x in r]}))
d.joinpath("resolver.json").write_text(json.dumps({"standaloneDns":{"host":"127.0.0.1","dnsPort":28153,"answerMode":"local_tun","ruleScope":"desktop"},"defaultClientId":"disposable","clients":{"disposable":{"enabled":True}}}))
PY
scope="$(printf 198.18.254.249/32 | shasum -a 256 | cut -d' ' -f1)"
printf 'bez.native-route-scope.v1\n%s:%s\n' "$uid" "$scope" > "$case_dir/route-approval"
printf 'bez.native-watchdog-dns-scope.v1\n%s\n%s\n%s\n' "$uid" "$location" "$service" > "$case_dir/dns-approval"
printf 'bez.native-watchdog-enrollment.v1\n' > "$case_dir/enrollment-approval"
printf 'bez.native-route-off-verification.v1\n' > "$case_dir/route-off-approval"
phase=provision-root-fixture-only-grants
sudo -n /usr/bin/install -o root -g wheel -m 644 "$case_dir/route-policy" "$support/native-xray-policy.json"
sudo -n /usr/bin/install -o root -g wheel -m 644 "$case_dir/resolver.json" "$support/native-watchdog-lab-resolver.json"
sudo -n /usr/bin/install -o root -g wheel -m 600 "$case_dir/route-approval" "$support/native-watchdog-product-routes.approved"
sudo -n /usr/bin/install -o root -g wheel -m 600 "$case_dir/dns-approval" "$support/native-watchdog-dns-scope.approved"
sudo -n /usr/bin/install -o root -g wheel -m 600 "$case_dir/enrollment-approval" "$support/native-watchdog-enrollment.enabled"
sudo -n /usr/bin/install -o root -g wheel -m 600 "$case_dir/route-off-approval" "$support/native-route-off-verification.enabled"
printf '%s ALL=(root) NOPASSWD: %s native-watchdog-enroll, %s native-watchdog-readback, %s native-watchdog-fd, %s native-watchdog-resolver-admission, %s native-watchdog-resolver-apply, %s native-watchdog-resolver-undo, %s native-watchdog-resolver-undo-receipt\n' \
  "$login" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" "$helper" > "$case_dir/lab-policy"
sudo -n /usr/sbin/visudo -c -f "$case_dir/lab-policy"
sudo -n /usr/bin/install -o root -g wheel -m 440 "$case_dir/lab-policy" "$policy"
phase=arm-installed-watchdog
! sudo -n /usr/sbin/lsof -nP -t -iUDP:28153 > "$case_dir/preexisting-dns"
[[ ! -s "$case_dir/preexisting-dns" ]]
printf '#!/bin/bash\nexit 0\n' > "$previous"; chmod 700 "$previous"; ln -s ./fixture-previous "$cli"
printf 'prior configuration\n' > "$app/config.json"
"$runtime/bez-canary-watchdog" arm --dir "$lease" --ttl 42 --max-seconds 45 \
  --candidate "$case_dir/candidate" --setup-candidate "$case_dir/candidate" > "$case_dir/arm.json"
cmp -s "$lease/watchdog" "$runtime/bez-canary-watchdog"
export BEZ_SETUP_STAGED_CLI="$case_dir/candidate" BEZ_SETUP_REQUIRE_WATCHDOG=1 BEZ_SETUP_WATCHDOG_DIR="$lease"
export BEZ_SETUP_REQUIRE_NETWORK_WITNESS=1 BEZ_JOINT_EXPIRY_FAULT_CLOCK="$case_dir/fault-uptime"
export BEZ_JOINT_UTUN_READY="$case_dir/guarded-utun" BEZ_JOINT_CASE_DIR="$case_dir"
BEZ_SETUP_WATCHDOG_SHA256="$(shasum -a 256 "$lease/watchdog" | cut -d' ' -f1)"
export BEZ_SETUP_WATCHDOG_SHA256
phase=actual-setup-fault
set +e
/usr/bin/python3 -I -c '
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
os.set_inheritable(fd, True)
os.environ["BEZ_RUNTIME_LOCK_FD"] = str(fd)
os.execv("/bin/bash", ["/bin/bash", sys.argv[2], "setup"])
' "$app/runtime.lock" "$case_dir/candidate"
rc=$?
set -e
[[ "$rc" -eq 137 && -s "$case_dir/active-generation" && -s "$BEZ_JOINT_EXPIRY_FAULT_CLOCK" ]]
[[ ! -L "$cli" && -f "$web" && "$(cat "$app/config.json")" == "candidate configuration" ]]
phase=native-safe-off-from-fault
/usr/bin/python3 -I scripts/check-macos-packaged-go-fault.py "$lease" "$app" "$cli" "$web" "$case_dir"
[[ "$(sudo -n "$support/native-watchdog-lab-service" read "$location" "$service")" == guarded-dns-not-applied ]]
! /usr/bin/dig @127.0.0.1 -p 28153 +time=1 +tries=1 +short bez-smart-dns.invalid A >/dev/null 2>&1
/usr/sbin/scutil --dns > "$out/default-dns-after"
/sbin/route -n get default | grep -E '^[[:space:]]*(gateway|interface):' > "$out/default-route-after"
cmp -s "$out/default-dns-before" "$out/default-dns-after"
cmp -s "$out/default-route-before" "$out/default-route-after"
echo "default-network:unchanged"
