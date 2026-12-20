import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = p => readFileSync(new URL("../" + p, import.meta.url), "utf8");

test("guarded DNS preimage is restricted to fixed root-owned SC scope, with legacy readback unchanged", () => {
  const broker=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_xray/macos.rs");
  const swift=read("src/macos-smart-dns.ts");
  assert.match(broker,/native-watchdog-dns-scope\.approved/);
  assert.match(broker,/read_guarded_root_file\(&path, 128\)/);
  assert.match(broker,/root_dns_observation\(uid, true\)/);
  assert.match(swift,/watchdog-preimage-service/);
  assert.match(swift,/expectedLocation == locationID/);
  assert.match(swift,/rows\.count == 1/);
  assert.match(swift,/== \["watchdog-preimage"\]/);
});

test("old global DNS writer cannot be mistaken for service-bound guarded apply", () => {
  const dns=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_dns/macos.rs");
  assert.match(dns,/guarded DNS service-bound write is not wired to exact recovery/);
  assert.doesNotMatch(dns,/context\.enable\(config, None, Some\(binding\)\)/);
  assert.match(dns,/context\.enable\(&input, selected\.as_deref\(\), None\)/);
});

test("guarded Swift CAS rechecks generation and SC preimages under lock and keeps a scoped rollback journal", () => {
  const swift=read("src/macos-smart-dns.ts");
  const cas=swift.slice(swift.indexOf("func guardedDNSCompareAndSwap"),swift.indexOf("func configure("));
  assert.match(cas,/SCPreferencesLock\(preferences, true\)/);
  assert.match(cas,/validateGuardedDNSGeneration\(generation\)/);
  assert.match(cas,/observedDigest == expectedDigest/);
  assert.match(cas,/guardedWriteNewJournal[\s\S]+SCNetworkProtocolSetConfiguration/);
  assert.match(cas,/observedDigest == journal\.appliedDigest/);
  assert.match(cas,/try scopedDigest\(reopened, location, serviceID\) == expectedDigest/);
  assert.doesNotMatch(cas,/\/etc\/hosts|FileManager\.default\.removeItem/);
});

test("the packaged fixed helper owns resolver admission and release stays off", () => {
  const broker=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_xray/macos.rs");
  const helper=read("src/macos-native-xray.ts");
  const privileges=read("src/macos-privileges.ts");
  assert.match(helper,/native-watchdog-resolver-admission/);
  assert.match(broker,/fn guarded_resolver_admission/);
  assert.match(broker,/native-watchdog-lab-resolver\.approved/);
  assert.match(broker,/guarded_dns_witness\(uid\)/);
  assert.match(broker,/routes\.as_slice\(\) != \[SYNTHETIC_GUARDED_ROUTE\]/);
  assert.match(broker,/bounded_guarded_resolver_artifact/);
  assert.match(broker,/activationPermitted.*false/);
  assert.doesNotMatch(privileges,/NOPASSWD:.*native-watchdog-resolver-admission/);
});

test("guarded resolver stop evidence is separate from generic safe-off", () => {
  const broker=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_xray/macos.rs");
  const swift=read("src/macos-smart-dns.ts");
  assert.match(broker,/fn guarded_resolver_undo_receipt/);
  assert.match(broker,/inspect_watchdog_readback\(uid, true\)/);
  assert.match(broker,/native-watchdog-scoped-dns-restored/);
  assert.match(broker,/guardedDNSCheckpointVerified/);
  assert.match(swift,/recordRestored\(\)/);
});

test("lab-only packaged DNS writes and undo reach scoped CAS through the fixed root helper", () => {
  const broker=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_xray/macos.rs");
  const helper=read("src/macos-native-xray.ts");
  const swift=read("src/macos-smart-dns.ts");
  assert.match(helper,/native-watchdog-resolver-apply/);
  assert.match(helper,/native-watchdog-resolver-undo/);
  assert.match(broker,/fn guarded_resolver_apply/);
  assert.match(broker,/fn guarded_resolver_undo/);
  assert.match(broker,/scoped-dns-cas/);
  assert.match(swift,/try guardedDNSCompareAndSwap\(apply:/);
  assert.match(broker,/record_guarded_dns_generation\(uid, &generation\)/);
});

test("the existing watchdog orders scoped undo and exact child shutdown before general off cleanup", () => {
  const watch=read("scripts/macos-canary/BezCanaryWatchdog.swift");
  assert.match(watch,/class GuardedLabResolver/);
  assert.match(watch,/func restoreAndStop\(\)[\s\S]*native-watchdog-resolver-undo-receipt[\s\S]*child\.terminate\(\)/);
  assert.match(watch,/try guardedResolver\?\.restoreAndStop\(\)[\s\S]*var receipt: Object/);
  assert.match(watch,/guardedLabResolverRequested/);
  assert.doesNotMatch(watch.slice(watch.indexOf("class GuardedLabResolver"), watch.indexOf("func watch(_ directory")),/kill\(child\.processIdentifier/);
});

test("the packaged watchdog arm admits only exact root package bytes, preserving user-owned arm", () => {
  const watch=read("scripts/macos-canary/BezCanaryWatchdog.swift");
  assert.match(watch,/func installedWatchdogDigest\(/);
  assert.match(watch,/let installedWatchdogPath = "\/Library\/Application Support\/BezVPN\/runtime\/bez-canary-watchdog"/);
  assert.match(watch,/original\.path == installedWatchdogPath/);
  assert.match(watch,/invokedURL\.path == installedWatchdogPath/);
  assert.match(watch,/baseline\["packagedWatchdogSHA256"\] = packagedDigest/);
  assert.match(watch,/try protectedFile\(original\.path, executable: true\)/);
  assert.match(watch,/actual == expected/);
  assert.match(watch,/try installedWatchdogDigest\(\) == digestFromArm/);
});

test("watchdog publishes only the exact root route and DNS checkpoint booleans", () => {
  const watch=read("scripts/macos-canary/BezCanaryWatchdog.swift");
  const fixture=read("scripts/check-macos-packaged-go-fault.py");
  assert.match(watch,/for key in \["guardedRouteCheckpointVerified", "guardedDNSCheckpointVerified"\]/);
  assert.match(watch,/if let observed = exactBoolean\(proof\[key\]\) \{ witness\[key\] = observed \}/);
  assert.match(fixture,/"guardedRouteCheckpointVerified": True, "guardedDNSCheckpointVerified": True/);
});
