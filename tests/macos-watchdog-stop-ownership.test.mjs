import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
test("expiry only claims absent STOP and arming cannot clear an existing STOP",()=>{
  const text=readFileSync(new URL("../scripts/macos-canary/BezCanaryWatchdog.swift",import.meta.url),"utf8");
  const stop=text.slice(text.indexOf("func publishStopIfAbsent("),text.indexOf("func knownPorts"));
  const arm=text.slice(text.indexOf("func arm("),text.indexOf("func watch("));
  assert.match(stop,/link\(staged\.path, url\.path\) == 0/);
  assert.match(stop,/errno == EEXIST/);
  assert.match(stop,/try publishStopIfAbsent/);
  assert.doesNotMatch(arm,/removeItem\(at: stopURL\)/);
});
