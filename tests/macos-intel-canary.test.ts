import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("native Intel canary refuses a non-Darwin host before creating a run or touching a client",()=>{
 if(process.platform==="darwin") return;
 const parent=mkdtempSync(join(tmpdir(),"bez-canary-platform-"));
 try {
  const runDir=join(parent,"run");
  const result=spawnSync("python3",[resolve("scripts/macos-intel-canary.py"),"prepare",
   "--run-dir",runDir,"--candidate",join(parent,"candidate"),"--candidate-sha256","a".repeat(64),
   "--source-commit","b".repeat(40),"--expected-version","1.3.0","--expected-installed-version","1.1.18","--expected-host","omnipotent.local",
   "--expected-user","vpnuser","--watchdog",join(parent,"watchdog"),"--watchdog-dir",join(parent,"lease")],
   {encoding:"utf8",timeout:5000});
  assert.equal(result.status,2);
  const out=JSON.parse(result.stdout);
  assert.equal(out.error,"darwin_intel_required");
  assert.equal(existsSync(runDir),false);
 } finally {rmSync(parent,{recursive:true,force:true})}
});


const safetyFixtureTimeoutMs = 15000;

function fixtureFailure(result: {
 error?: Error & {code?: string}; signal: string | null; status: number | null;
 stderr: string; stdout: string;
}, timeoutMs: number): string {
 const failure = result.error?.code || result.error?.name || "fixture failed";
 const tail = [result.stderr, result.stdout].filter(Boolean).join("\n").slice(-4096).trimEnd();
 return `${failure}; signal=${result.signal ?? "none"}; exit=${result.status ?? "none"}; fixture deadline=${timeoutMs}ms${tail ? "\n" + tail : ""}`;
}

test("native canary safety helpers reject expired/replaced leases and preserve independent settings",()=>{
 const result=spawnSync("python3",["-u",resolve("tests/macos_intel_canary_safety.py"),"-v"],
  {encoding:"utf8",timeout:safetyFixtureTimeoutMs});
 assert.equal(result.status,0,fixtureFailure(result,safetyFixtureTimeoutMs));
});

test("fixture child failure reports the timeout and last completed case",()=>{
 const fixture = {error: Object.assign(new Error("spawn timed out"),{code:"ETIMEDOUT"}),
  signal:"SIGTERM",status:null,stderr:"case_one ... ok\ncase_two ... ",stdout:""};
 assert.match(fixtureFailure(fixture,15000),/ETIMEDOUT.*SIGTERM.*15000ms/);
 assert.match(fixtureFailure(fixture,15000),/case_two/);
});
