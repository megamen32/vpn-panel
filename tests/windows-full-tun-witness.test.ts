import test from "node:test";
import assert from "node:assert/strict";
import { reviewWindowsFullTunWitness, type FullTunWitness } from "../src/windows-full-tun-witness.js";
const candidate = "a".repeat(64), snapshot = "b".repeat(64), active = "c".repeat(64);
const fixture: FullTunWitness = {
  candidate, before:{order:1,state:snapshot}, active:{order:2,state:active}, restored:{order:7,state:snapshot},
  probes:[{leg:"ipv4-tcp",order:3,viaExpectedExit:true},{leg:"ipv4-udp",order:4,viaExpectedExit:true},
    {leg:"ipv6-tcp",order:5,viaExpectedExit:true},{leg:"ipv6-udp",order:6,viaExpectedExit:true}],
};
test("read-only review is blocked without explicit Full capability and candidate identity",()=>{
  assert.equal(reviewWindowsFullTunWitness(null,fixture),"blocked");
  assert.equal(reviewWindowsFullTunWitness({candidate,full:false},fixture),"blocked");
  assert.equal(reviewWindowsFullTunWitness({candidate:"d".repeat(64),full:true},fixture),"candidate_mismatch");
});
test("four unique witnessed legs must follow activation and precede matching restoration",()=>{
  const opt={candidate,full:true};
  assert.equal(reviewWindowsFullTunWitness(opt,fixture),"witness_matches");
  assert.equal(reviewWindowsFullTunWitness(opt,{...fixture,probes:fixture.probes.slice(0,3)}),"probe_missing");
  assert.equal(reviewWindowsFullTunWitness(opt,{...fixture,probes:[...fixture.probes.slice(0,3),fixture.probes[0]]}),"probe_missing");
  assert.equal(reviewWindowsFullTunWitness(opt,{...fixture,probes:fixture.probes.map((p,i)=>i===1?{...p,viaExpectedExit:false}:p)}),"probe_failed");
  assert.equal(reviewWindowsFullTunWitness(opt,{...fixture,restored:{order:7,state:active}}),"restore_mismatch");
  assert.equal(reviewWindowsFullTunWitness(opt,{...fixture,restored:{order:6,state:snapshot}}),"event_order");
});

test("the CLI defaults blocked and cannot claim live acceptance for a matching fixture",async()=>{
  const {spawnSync}=await import("node:child_process");
  const run=(...args:string[])=>spawnSync(process.execPath,[...process.execArgv,
    "scripts/review-windows-full-tun-witness.ts",...args],{input:JSON.stringify(fixture),encoding:"utf8"});
  assert.equal(run().status,2);
  assert.equal(JSON.parse(run().stdout).result,"blocked");
  const reviewed=run("--fixture-only",candidate,"full");
  assert.equal(reviewed.status,0,reviewed.stderr);
  assert.deepEqual(JSON.parse(reviewed.stdout),{
    schema:"bez.windows.full-tun.fixture-review.v1",result:"witness_matches",activation:"not-authorized",
  });
});
