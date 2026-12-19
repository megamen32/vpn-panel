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
