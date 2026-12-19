#!/bin/bash
set -euo pipefail
umask 077
[[ "$(uname -s)" == Darwin &&
   "${GITHUB_ACTIONS:-}" == true &&
   "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_REF:-}" == refs/heads/acceptance/macos-root-joint-receipt ]]
uid="$(id -u)"; [[ "$uid" -ge 500 && "$uid" =~ ^[0-9]+$ ]]
scratch="$(mktemp -d "$RUNNER_TEMP/bez-joint.XXXXXXXX")"
support="/Library/Application Support/BezVPN"
helper="/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"
[[ ! -e "$support" && ! -L "$support" && ! -e "$helper" && ! -L "$helper" ]]
installed=0
cleanup() {
  set +e
  if [[ "$installed" == 1 ]]; then sudo -n /bin/rm -f "$helper"; sudo -n /bin/rm -rf "$support"; fi
  rm -rf "$scratch"
}
trap cleanup EXIT
node --input-type=module - "$scratch" "$uid" <<'JS'
import {readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
const [dir,uid]=process.argv.slice(2);
const read=name=>readFileSync(name,"utf8");
const backtick=String.fromCharCode(96);
const raw=(file,name)=>read(file).split("export const "+name+" = String.raw"+backtick)[1].split(backtick)[0];
const port=read("src/bez-smart-dns-core.ts").match(/BEZ_SMART_DNS_PORTS = \{ macos: ([0-9]+),/)?.[1];
if (!port || !/^[0-9]+$/.test(uid)) throw Error("cannot build fixed test artifacts");
const swift=raw("src/macos-smart-dns.ts","macosSmartDnsPreferences").replaceAll("$"+"{BEZ_DNS_RESOLVER_PORT}",port);
const adapter=raw("src/macos-native-xray.ts","nativeXrayHelperShell").replaceAll("__BEZ_PROXY_UID__",uid);
writeFileSync(join(dir,"dns.swift"),swift);
writeFileSync(join(dir,"fixed-helper"),'#!/bin/bash\nset -euo pipefail\nexport PATH=/usr/bin:/bin:/usr/sbin:/sbin\numask 077\n[[ $# -eq 1 && "$(id -u)" -eq 0 ]] || exit 2\nsupport="/Library/Application Support/BezVPN"\ncase "$1" in native-watchdog-enroll|native-watchdog-readback) ;; *) exit 2 ;; esac\n'+adapter+'\nexit 2\n');
writeFileSync(join(dir,"policy"),JSON.stringify({schema:"bez.native-xray-policy.v1",ownerUid:Number(uid),bypassCidrs:["198.18.0.0/15"]}));
JS
xcrun swiftc "$scratch/dns.swift" -o "$scratch/smart-dns-preferences"
cargo +1.82.0 build --locked --manifest-path rust/bez-autoheal/Cargo.toml -p bez-agent --bin bez-native-xray
native=rust/bez-autoheal/target/debug/bez-native-xray
[[ -x "$native" ]]
printf 'bez.native-watchdog-enrollment.v1\n' > "$scratch/fixture-approval"
installed=1
sudo -n /usr/bin/install -d -o root -g wheel -m 755 "/Library/PrivilegedHelperTools" "$support" "$support/runtime"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$native" "$support/runtime/bez-native-xray"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$scratch/smart-dns-preferences" "$support/smart-dns-preferences"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$scratch/fixed-helper" "$helper"
sudo -n /usr/bin/install -o root -g wheel -m 644 "$scratch/policy" "$support/native-xray-policy.json"
a="$(printf a%.0s {1..64})"
b="$(printf b%.0s {1..64})"
attempt() { printf '%s\n' "$2" | sudo -n "$helper" "$1"; }
if attempt native-watchdog-enroll "$a"; then echo 'unprovisioned command allowed' >&2; exit 1; fi
sudo -n /usr/bin/install -o root -g wheel -m 600 "$scratch/fixture-approval" "$support/native-watchdog-enrollment.enabled"
[[ "$(attempt native-watchdog-enroll "$a")" == native-watchdog-enrollment-bound ]]
if attempt native-watchdog-enroll "$b"; then echo 'replacement root receipt admitted' >&2; exit 1; fi
if attempt native-watchdog-readback "$a"; then echo 'unexpired receipt admitted' >&2; exit 1; fi
sleep 31
if attempt native-watchdog-readback "$b"; then echo 'mismatched transaction readback admitted' >&2; exit 1; fi
attempt native-watchdog-readback "$a" > "$scratch/receipt"
node --input-type=module - "$scratch/receipt" <<'JS'
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const r=JSON.parse(readFileSync(process.argv[2],"utf8"));
assert.equal(r.schema,"bez.native-watchdog-network-readback.v1");
assert.equal(r.activationPermitted,false);
assert.ok(r.expectedRoutesAbsent>0 && r.confirmedRoutesAbsent===r.expectedRoutesAbsent && r.routePreimageMatches);
assert.ok(r.expectedDNSServices>0 && r.observedDNSServices===r.expectedDNSServices && r.dnsPreimageMatches);
console.log(JSON.stringify({jointReadback:"root-enrolled-exact-route-and-dns-preimages",enrollmentExpired:true,networkMutated:false}));
JS
