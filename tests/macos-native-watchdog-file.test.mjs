import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {readFileSync} from "node:fs";
import {renderWatchdogFileCandidate} from "../scripts/check-macos-watchdog-file.mjs";

test("the native expiry job uses the generated installer and real launchd, not a forced expiry command",()=>{
  const read=(name)=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
  const shell=renderWatchdogFileCandidate(read("src/macos-packaged-setup.ts"),read("src/macos-setup-recovery.ts"));
  const syntax=spawnSync("/bin/bash",["-n"],{input:shell,encoding:"utf8"});
  assert.equal(syntax.status,0,syntax.stderr);
  assert.match(shell,/setup_bez/);
  assert.match(shell,/setup_replace_managed/);
  assert.match(shell,/kill -KILL "\$PPID"/);
  const gate=read("scripts/check-macos-watchdog-file.sh");
  assert.match(gate,/launchctl print "gui\/\$uid"/);
  assert.match(gate,/watchdog" arm/);
  assert.match(gate,/verify-files/);
  assert.doesNotMatch(gate,/watchdog" expire|launchctl.*kickstart/);
});

test("the native guard gets the protected proxy store required by the real installed component", () => {
  const gate = readFileSync(new URL("../scripts/check-macos-watchdog-file.sh", import.meta.url), "utf8");
  const store = 'sudo -n /usr/bin/install -d -o root -g wheel -m 700 "$root_support/proxy-state" "$root_support/proxy-state/$uid"';
  assert.ok(gate.includes(store), "bootstrap the real root-owned journal hierarchy");
  assert.ok(gate.indexOf(store) < gate.indexOf('"$case_dir/watchdog" arm'), "journal must be ready before arming");
});

test("a missing native recovery receipt reports the exact observed watchdog phase without raw state", () => {
  const gate = readFileSync(new URL("../scripts/check-macos-watchdog-file.sh", import.meta.url), "utf8");
  assert.match(gate, /"cleanupPhase":receipt.get/);
  assert.match(gate, /"watchdogAlive":status.get/);
  assert.doesNotMatch(gate, /print\(json.dumps\(status\)\)/);
});

test("root inventory projects only bounded native child progress while retaining existing result checks", () => {
  const swift = readFileSync(new URL("../scripts/macos-canary/BezCanaryWatchdog.swift", import.meta.url), "utf8");
  const gate = readFileSync(new URL("../scripts/check-macos-watchdog-file.sh", import.meta.url), "utf8");
  for (const stage of ["spawn-attempt", "spawned", "join-start", "join-complete", "result"]) assert.ok(swift.includes('trace("' + stage + '")'), stage);
  assert.match(swift, /loadedRootJobs\(trace: \{ index, stage in/);
  assert.match(swift, /"cleanupObservedUptime": Clock.now.uptime/);
  assert.match(gate, /"cleanupObservedUptime":receipt.get/);
});
