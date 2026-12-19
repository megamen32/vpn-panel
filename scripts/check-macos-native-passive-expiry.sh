#!/bin/bash
# Disposable hosted native same-lease DNS, route, and installer rollback.
set -euo pipefail
umask 077
[[ "$(uname -s)" == Darwin &&
   "${GITHUB_ACTIONS:-}" == true &&
   "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_REF:-}" == refs/heads/acceptance/macos-native-passive-expiry ]]
uid="$(id -u)"; login="$(id -un)"
[[ "$uid" -ge 500 && "$login" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ && -n "$RUNNER_TEMP" ]]
launchctl print "gui/$uid" >/dev/null
root_helper=/Library/PrivilegedHelperTools/com.bezrabotnyi.bez
root_support="/Library/Application Support/BezVPN"
policy=/private/etc/sudoers.d/zz-bez-watchdog-passive-fixture
label=com.bezrabotnyi.bez-canary-watchdog
guard="$HOME/Library/Application Support/BezCanary"
app="$HOME/Library/Application Support/BezVPN"
bin="$HOME/.local/bin"
launch="$HOME/Library/LaunchAgents"
cli="$bin/bez"; previous="$bin/fixture-previous"
web="$launch/com.bezrabotnyi.bez-web.plist"
for path in "$root_helper" "$root_support" "$policy" "$guard" "$app" "$cli" "$previous" "$web" "$launch/$label.plist"; do
  [[ ! -e "$path" && ! -L "$path" ]] || { echo "unexpected existing Bez state" >&2; exit 1; }
done
mkdir -p "$bin" "$launch"
mkdir "$guard" "$app"
case_dir="$guard/native-test"; mkdir "$case_dir"
lease="$guard/native-lease"
installed_root=0
cleanup() {
  set +e
  [[ ! -e "$launch/$label.plist" ]] || launchctl bootout "gui/$uid" "$launch/$label.plist" >/dev/null 2>&1
  rm -f "$launch/$label.plist" "$cli" "$previous" "$web"
  if [[ -f "$lease/setup-binding.json" && ! -L "$lease/setup-binding.json" ]]; then
    nonce="$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("nonce",""))' "$lease/setup-binding.json")"
    if [[ "$nonce" =~ ^[.]bez-setup[.][a-zA-Z0-9]{8}$ && -d "$bin/$nonce" && ! -L "$bin/$nonce" ]]; then
      rm -rf "$bin/$nonce"
    fi
  fi
  if [[ "$installed_root" == 1 ]]; then
    sudo -n "$root_helper" dns-off >/dev/null 2>&1 || true
    sudo -n "$root_helper" vpn-off >/dev/null 2>&1 || true
    sudo -n /bin/rm -f "$root_helper" "$policy"
    sudo -n /bin/rm -rf "$root_support"
  fi
  rm -rf "$guard" "$app"
}
trap cleanup EXIT
node scripts/check-macos-watchdog-file.mjs render "$case_dir"
node scripts/render-macos-joint-expiry-fixture.mjs "$case_dir" "$uid"
xcrun swiftc "$case_dir/isolated-dns.swift" -o "$case_dir/isolated-dns"
cargo +1.82.0 build --locked --manifest-path rust/bez-autoheal/Cargo.toml -p bez-agent --bin bez --bin bez-tray --bin bez-native-xray --bin bez-native-dns
runtime_dir="$case_dir/reviewed-native"; mkdir "$runtime_dir"
native_bin="$PWD/rust/bez-autoheal/target/debug"
for artifact in bez bez-native-xray bez-tray bez-native-dns; do
  install -m 700 "$native_bin/$artifact" "$runtime_dir/$artifact"
done
"$runtime_dir/bez" runtime identity --json > "$case_dir/runtime-identity.json"
python3 -I - "$runtime_dir" "$case_dir/runtime-identity.json" <<'PY'
import hashlib,json,pathlib,sys
d=pathlib.Path(sys.argv[1]); i=json.load(open(sys.argv[2]))
m={k:i[k] for k in ("version","sourceCommit","platform")}
m["schema"]="bez.runtime.v1"
m["artifacts"]={p.name:{"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"bytes":p.stat().st_size} for p in d.iterdir()}
(d/"runtime-manifest.json").write_text(json.dumps(m))
PY
"$runtime_dir/bez" runtime verify "$runtime_dir" >/dev/null
shasum -a 256 "$runtime_dir/runtime-manifest.json" > "$case_dir/passive-manifest.sha256"
native="$native_bin/bez-native-xray"
[[ -x "$native" ]]
printf 'bez.native-watchdog-enrollment.v1\n' > "$case_dir/fixture-approval"
xcrun swiftc -O scripts/macos-canary/BezCanaryWatchdog.swift -o "$case_dir/watchdog"
xcrun swiftc -O "$case_dir/network-control.swift" -o "$case_dir/network-control"
cat > "$case_dir/root-helper" <<ROOT
#!/bin/bash
set -euo pipefail
[[ \$# -eq 1 && "\$(id -u)" -eq 0 ]] || exit 2
case "\$1" in
  proxy-capabilities|proxy-off) exec "$root_support/bez-network-control" "\$1" --owner-uid "$uid" ;;
  native-watchdog-enroll) exec "$root_support/runtime/bez-native-xray" enroll-watchdog --owner-uid "$uid" ;;
  native-watchdog-readback) exec "$root_support/runtime/bez-native-xray" readback-watchdog --owner-uid "$uid" ;;
  dns-off|vpn-off|fixture-network-apply) exec "$root_support/isolated-expiry/scoped-root" "\$1" ;;
  *) exit 2 ;;
esac
ROOT
# Exact actions only. The disposable network writer refuses all other scopes.
printf '%s ALL=(root) NOPASSWD: %s proxy-capabilities, %s proxy-off, %s dns-off, %s vpn-off, %s native-watchdog-enroll, %s native-watchdog-readback, %s fixture-network-apply\n' \
  "$login" "$root_helper" "$root_helper" "$root_helper" "$root_helper" "$root_helper" "$root_helper" "$root_helper" > "$case_dir/sudoers"
sudo -n /usr/sbin/visudo -c -f "$case_dir/sudoers"
installed_root=1
if [[ ! -d "/Library/PrivilegedHelperTools" ]]; then
  sudo -n /usr/bin/install -d -o root -g wheel -m 755 "/Library/PrivilegedHelperTools"
fi
sudo -n /usr/bin/install -d -o root -g wheel -m 755 "$root_support"
# Same empty protected journal hierarchy as the packaged root component.
sudo -n /usr/bin/install -d -o root -g wheel -m 700 "$root_support/proxy-state" "$root_support/proxy-state/$uid"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$case_dir/network-control" "$root_support/bez-network-control"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$case_dir/root-helper" "$root_helper"
sudo -n /usr/bin/install -o root -g wheel -m 440 "$case_dir/sudoers" "$policy"
sudo -n /usr/bin/install -d -o root -g wheel -m 755 "$root_support/runtime"
sudo -n /usr/bin/install -d -o root -g wheel -m 700 "$root_support/isolated-expiry"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$native" "$root_support/runtime/bez-native-xray"
sudo -n /usr/bin/install -o root -g wheel -m 755 "$case_dir/isolated-dns" "$root_support/smart-dns-preferences"
sudo -n /usr/bin/install -o root -g wheel -m 755 scripts/macos-joint-expiry-scoped-root.sh "$root_support/isolated-expiry/scoped-root"
sudo -n /usr/bin/install -o root -g wheel -m 644 "$case_dir/route-policy" "$root_support/native-xray-policy.json"
sudo -n /usr/bin/install -o root -g wheel -m 600 "$case_dir/fixture-approval" "$root_support/native-watchdog-enrollment.enabled"
sudo -n "$root_support/smart-dns-preferences" seed
printf '#!/bin/bash\nexit 0\n' > "$previous"; chmod 700 "$previous"; ln -s ./fixture-previous "$cli"
printf 'prior configuration\n' > "$app/config.json"
plist="/Library/Preferences/SystemConfiguration/preferences.plist"
printf '%s\n' "$(shasum -a 256 "$plist" | cut -d' ' -f1)" > "$case_dir/network-before"
/sbin/route -n get default | grep -E '^[[:space:]]*(gateway|interface):' >> "$case_dir/network-before"
"$case_dir/watchdog" arm --dir "$lease" --ttl 38 --max-seconds 42 \
  --candidate "$case_dir/candidate" --setup-candidate "$case_dir/candidate" > "$case_dir/arm.json"
export BEZ_SETUP_STAGED_CLI="$case_dir/candidate"
export BEZ_SETUP_REQUIRE_WATCHDOG=1 BEZ_SETUP_WATCHDOG_DIR="$lease"
export BEZ_SETUP_REQUIRE_NETWORK_WITNESS=1 BEZ_JOINT_EXPIRY_FIXTURE=1
export BEZ_PASSIVE_FAULT_WITNESS="$case_dir/actual-fault-uptime"
BEZ_SETUP_WATCHDOG_SHA256="$(shasum -a 256 "$lease/watchdog" | cut -d' ' -f1)"
export BEZ_SETUP_WATCHDOG_SHA256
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
[[ "$rc" -eq 137 ]]
[[ -f "$lease/setup-binding.json" && ! -L "$cli" && -f "$web" && "$(cat "$app/config.json")" == "candidate configuration" ]]
# No heartbeat or manual expiry. Check exact watcher and file contents ourselves.
python3 -I - "$lease" "$app" "$cli" "$web" verify-files <<'PY'
import json, os, pathlib, subprocess, sys, time
lease, app, cli, web = map(pathlib.Path,sys.argv[1:5])
end=time.monotonic()+145
while time.monotonic()<end:
    result=subprocess.run([str(lease/"watchdog"),"status","--dir",str(lease)],capture_output=True,check=True,timeout=5)
    status=json.loads(result.stdout)
    receipt=status.get("receipt",{})
    replay=receipt.get("setupFileReplay")
    if replay:
        assert status["phase"]=="expired" and status["watchdogAlive"] is True and status["manualStop"] is True, status
        assert status["safeOff"] is True and receipt["forced"] is False, receipt
        proof=replay.pop("guardedNetworkWitness",None)
        assert proof=={"status":"root-readback-observed","routePreimageMatches":True,"dnsPreimageMatches":True,"activationPermitted":False}, replay
        assert replay=={"status":"acknowledged-files-restored","restored":3,"alreadyBefore":2,"unacknowledged":0,"servicesRestarted":False}, replay
        state=json.loads((lease/"state.json").read_text())
        elapsed=time.monotonic()-state["expiredAtUptime"]
        assert 0<elapsed<=100, elapsed
        assert os.readlink(cli)=="./fixture-previous"
        assert (app/"config.json").read_bytes()==b"prior configuration\n" and not os.path.lexists(web)
        print(json.dumps({"phase":"verified-actual-joint-expiry","expired":True,"watchdogWasIndependent":True,"elapsedAfterExpiry":round(elapsed,3),"restored":3,"servicesRestarted":False,"actualOwnedRoute":True,"actualIsolatedDNS":True}))
        break
    time.sleep(0.5)
else:
    print(json.dumps({"phase":status.get("phase"),"watchdogAlive":status.get("watchdogAlive"),
        "manualStop":status.get("manualStop"),"cleanupPhase":receipt.get("cleanupPhase"),
        "safeOff":receipt.get("safeOff"),"stablePasses":receipt.get("stablePasses"),
        "cleanupObservedUptime":receipt.get("cleanupObservedUptime"),"observedUptime":time.monotonic(),
        "errors":[str(error).replace(str(pathlib.Path.home()),"<home>")[:160]
                  for error in receipt.get("errors",[])[:5]]}), file=sys.stderr)
    raise SystemExit("real watchdog did not return a file recovery receipt")
PY
printf '%s\n' "$(shasum -a 256 "$plist" | cut -d' ' -f1)" > "$case_dir/network-after"
/sbin/route -n get default | grep -E '^[[:space:]]*(gateway|interface):' >> "$case_dir/network-after"
cmp -s "$case_dir/network-before" "$case_dir/network-after"
echo "default-network:unchanged"
shasum -a 256 -c "$case_dir/passive-manifest.sha256"
"$runtime_dir/bez" runtime verify "$runtime_dir" >/dev/null
python3 -I scripts/check-macos-passive-daemon-fixture.py "$runtime_dir" "$lease" "$BEZ_PASSIVE_FAULT_WITNESS"
printf '%s\n' "$(shasum -a 256 "$plist" | cut -d' ' -f1)" > "$case_dir/network-after-passive"
/sbin/route -n get default | grep -E '^[[:space:]]*(gateway|interface):' >> "$case_dir/network-after-passive"
cmp -s "$case_dir/network-before" "$case_dir/network-after-passive"
echo "default-network-after-passive:unchanged"
