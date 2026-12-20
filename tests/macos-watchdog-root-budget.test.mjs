import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
test("owned macOS DNS/VPN rollback consumes one native monotonic cleanup budget",()=>{
  const text=readFileSync(new URL("../scripts/macos-canary/BezCanaryWatchdog.swift",import.meta.url),"utf8");
  const source=text.slice(text.indexOf("func rootOffCommands("),text.indexOf("struct OffStability"));
  assert.match(source,/let deadline = started \+ rootCleanupTimeout/);
  assert.match(source,/let budget = deadline - observed - reserve - rootCleanupTerminationReserve/);
  assert.match(source,/dnsResult = attempt\("dns-off", required: dns, reserve: vpn \? rootCleanupVPNReserve : 0\)/);
  assert.match(source,/vpnResult = attempt\("vpn-off", required: vpn, reserve: 0\)/);
  assert.doesNotMatch(source,/run\("dns-off", rootCleanupTimeout\)|run\("vpn-off", rootCleanupTimeout\)/);
});
