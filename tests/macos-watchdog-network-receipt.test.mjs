import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const read=name=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
test("guarded receipt records the fixed installed DNS preimage before effects and compares the same generation",()=>{
  const adapter=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_xray/macos.rs");
  const swift=read("src/macos-smart-dns.ts");
  assert.match(swift,/func watchdogDnsPreimage/);
  assert.match(adapter,/\["watchdog-preimage"\]/);
  assert.match(adapter,/receipt\.exact_dns_scope/);
  assert.match(adapter,/"activationPermitted":false/);
  assert.doesNotMatch(swift.slice(swift.indexOf("func watchdogDnsPreimage"),swift.indexOf("func configure")),/SCPreferencesApplyChanges|SCPreferencesCommitChanges/);
});

test("guarded setup enrolls root before its first managed write; exact expiry consumes the same bound bytes",()=>{
  const shell=read("src/macos-packaged-setup.ts");
  const swift=read("scripts/macos-canary/BezCanaryWatchdog.swift");
  assert.match(shell,/--network-witness.*BEZ_SETUP_REQUIRE_NETWORK_WITNESS/);
  assert.match(swift,/fixedNetworkWitness\("native-watchdog-enroll", bindingSHA:/);
  assert.match(swift,/fixedNetworkWitness\("native-watchdog-readback", bindingSHA: digest\(record\)/);
  assert.match(swift,/guardedNetworkWitness/);
});

test("joint safe-off uses a monotonic actual fault witness and does not restart services",()=>{
  const candidate=read("scripts/check-macos-watchdog-file.mjs");
  const runner=read("scripts/check-macos-joint-expiry.sh");
  const mutation=candidate.indexOf('fixture-network-apply');
  const clock=candidate.indexOf('time.monotonic()');
  const kill=candidate.indexOf('kill -KILL "$PPID"');
  assert.ok(mutation>=0 && mutation<clock && clock<kill);
  assert.match(runner,/0<fault_elapsed<=100/);
  assert.match(runner,/"servicesRestarted":False/);
  assert.match(runner,/"activationPermitted":False/);
});

test("guarded native integration checks actual runtime descriptor and exact ABSENCE, not a fixture route delete",()=>{
  const shell=read("scripts/check-macos-guarded-utun-safeoff.sh");
  const helper=read("scripts/macos-joint-expiry-scoped-root.sh");
  const holder=read("scripts/check-macos-guarded-fd-holder.py");
  assert.match(holder,/SCM_RIGHTS/);
  assert.match(holder,/if_nametoindex/);
  assert.match(holder,/sendall\(binding\)/);
  assert.match(shell,/"guardedRouteCheckpointVerified":True/);
  assert.match(shell,/0<fault_elapsed<=100/);
  assert.match(shell,/"servicesRestarted":False/);
  assert.match(helper,/verify-routes-off.*guarded-utun/);
  assert.doesNotMatch(shell,/kickstart/);
});

test("guarded fault and receipt use a single cross-process Darwin clock and safe empty diagnostics",()=>{
  const shell=read("scripts/check-macos-guarded-utun-safeoff.sh");
  const candidate=read("scripts/check-macos-watchdog-file.mjs");
  const clock=read("scripts/macos-fixture-uptime.py");
  assert.match(candidate,/macos-fixture-uptime\.py/);
  assert.match(shell,/run_path\("scripts\/macos-fixture-uptime\.py"\)\["uptime_seconds"\]/);
  assert.match(shell,/status=\{\}; receipt=\{\}/);
  assert.match(clock,/mach_absolute_time/);
});
