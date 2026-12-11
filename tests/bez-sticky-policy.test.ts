import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { embeddedBezPublication, parseBezPublication, legacyBezPublication, macosRecommendedPolicyPython } from "../src/bez-recommended-policy.js";

const group = {id:"docs",name:"Docs",domains:["claude.ai"],country:"us",strategy:"leastping",
  maxLatencyMs:2000,minSpeedMbps:5,check:"claude",
  selection:{mode:"sticky",affinity:"egress-ip"},
  egressGuard:{denyCountries:["RU"],unknown:"block"}};
test("generic group publishes sticky selection and an independent country guard",()=>{
  const parsed=parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[group]});
  assert.deepEqual(parsed.groups[0].selection,{...group.selection,allowSystem:false});
  assert.deepEqual(parsed.groups[0].egressGuard,group.egressGuard);
});
test("new AI preset holds an adequate IP and retains preferred US",()=>{
  const ai=embeddedBezPublication().groups.find(g=>g.id==="bez-ai-us")!;
  assert.equal(ai.country,"us");
  assert.equal(ai.maxLatencyMs,2000);
  assert.equal(ai.minSpeedMbps,5);
  assert.deepEqual(ai.selection,{mode:"sticky",affinity:"egress-ip",allowSystem:false});
  assert.equal(ai.egressGuard,undefined);
});
test("invalid sticky or guard configurations cannot silently weaken the policy",()=>{
  for(const selection of [{mode:"always",affinity:"egress-ip"},{mode:"sticky",affinity:"route-tag"},{mode:"sticky",affinity:"egress-ip",bypass:true}]){
    assert.throws(()=>parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,selection}]}));
  }
  assert.throws(()=>parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,egressGuard:{denyCountries:["RU"],unknown:"allow"}}]}));
});
test("legacy recommendation response excludes fields its old controller cannot parse",()=>{
  const parsed=parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,id:"123456abcdef",check:"neutral",egressGuard:undefined}]});
  const old=legacyBezPublication(parsed);
  assert.equal("selection" in old.groups[0],false);
  assert.equal("egressGuard" in old.groups[0],false);
});

test("legacy clients cannot silently drop an enabled hard guard",()=>{
  const parsed=parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[group]});
  assert.throws(()=>legacyBezPublication(parsed),/schema 2/);
});


test("packaged recovery controller refuses an enabled guard and preserves a disabled group",()=>{
  const script="import json,sys\n"+macosRecommendedPolicyPython+
    "\ntry:\n bez_publication_validate(json.loads(sys.stdin.read()))\nexcept ValueError as error:\n print(str(error))\n sys.exit(3)\n";
  const publication={schema:2,revision:"2026-12-09.2",sites:{},groups:[group]};
  const enabled=spawnSync("python3",["-c",script],{input:JSON.stringify(publication),encoding:"utf8"});
  assert.equal(enabled.status,3,enabled.stderr);
  assert.match(enabled.stdout,/cannot enforce egress guards/);
  const disabled=spawnSync("python3",["-c",script],{input:JSON.stringify({...publication,groups:[{...group,enabled:false}]}),encoding:"utf8"});
  assert.equal(disabled.status,0,disabled.stderr);
});

test("system-route permission defaults off and preserves explicit booleans",()=>{
  const base={schema:2,revision:"2026-12-09.2",sites:{},groups:[group]};
  assert.equal(parseBezPublication(base).groups[0].selection?.allowSystem,false);
  for(const allowSystem of [true,false]){
    assert.equal(parseBezPublication({...base,groups:[{...group,selection:{...group.selection,allowSystem}}]}).groups[0].selection?.allowSystem,allowSystem);
  }
  assert.throws(()=>parseBezPublication({...base,groups:[{...group,selection:{...group.selection,allowSystem:"true"}}]}));
});
