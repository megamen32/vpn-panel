import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { embeddedBezPublication, parseBezPublication, legacyBezPublication, macosRecommendedPolicyPython } from "../src/bez-recommended-policy.js";
import { macosSiteRulesCore, macosSiteRulesPython } from "../src/macos-site-rules.js";

const group = {id:"docs",name:"Docs",domains:["claude.ai"],country:"us",strategy:"leastping",
  maxLatencyMs:2000,minSpeedMbps:5,check:"claude",
  selection:{mode:"sticky",affinity:"egress-ip"},
  egressGuard:{denyCountries:["RU"],unknown:"block"}};
test("generic group publishes sticky selection and an independent country guard",()=>{
  const parsed=parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[group]});
  assert.deepEqual(parsed.groups[0].selection,{...group.selection,allowSystem:false});
  assert.deepEqual(parsed.groups[0].egressGuard,group.egressGuard);
});
test("new AI preset keeps a healthy IP without a preferred country",()=>{
  const ai=embeddedBezPublication().groups.find(g=>g.id==="bez-ai-us")!;
  assert.equal(ai.country,"auto");
  assert.equal(ai.strategy,"maxspeed");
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

test("generic exit restrictions preserve arbitrary countries and exact IP/CIDR rules",()=>{
  const guard={denyCountries:[" fi ","JP"],denyIps:[" 8.8.8.8 ","2001:4860:abcd::1/32","::ffff:1.1.1.1/128"],unknown:"block"};
  const parsed=parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,egressGuard:guard}]});
  assert.deepEqual(parsed.groups[0].egressGuard,{...guard,denyCountries:["FI","JP"],denyIps:["8.8.8.8","2001:4860:abcd::1/32","::ffff:1.1.1.1/128"]});
  assert.throws(()=>legacyBezPublication(parsed),/schema 2/);
  const empty=parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,egressGuard:{denyCountries:[],unknown:"block"}}]});
  assert.deepEqual(empty.groups[0].egressGuard,{denyCountries:[],unknown:"block"});
});

test("exit IP restrictions reject malformed, duplicate and oversized lists",()=>{
  const invalid=["","example.org","8.8.8.8:443","[2001:4860::1]","8.8.8.8/33","2001:4860::1/129",
    "8.8.8.8/-1","8.8.8.8/+24","8.8.8.8/ 24","8.8.8.8/24/25","8.8.8.8/","8.8.8.8/24.0","8.8.08.8","fe80::1%en0","::ffff:8.8.8.8/80"];
  for(const denyIps of [...invalid.map(value=>[value]),["8.8.8.8"," 8.8.8.8 "],Array.from({length:257},(_,i)=>`10.0.${Math.floor(i/256)}.${i%256}`),null,"8.8.8.8"]){
    assert.throws(()=>parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,egressGuard:{denyCountries:[],denyIps,unknown:"block"}}]}),undefined,JSON.stringify(denyIps));
  }
  for(const denyIps of [[],["0.0.0.0/0","::/0","8.8.8.8/32","2001:4860::1/128","::ffff:8.8.8.8/96"]]){
    assert.doesNotThrow(()=>parseBezPublication({schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,egressGuard:{denyCountries:[],denyIps,unknown:"block"}}]}));
  }
});

test("recovery parser preserves disabled IP restrictions and refuses enabled enforcement",()=>{
  const script="import json,sys\n"+macosRecommendedPolicyPython+
    "\ntry:\n print(json.dumps(bez_publication_validate(json.loads(sys.stdin.read()))))\nexcept ValueError as error:\n print(str(error))\n sys.exit(3)\n";
  const guard={denyCountries:["JP","CN"],denyIps:["8.8.8.8","2001:4860::/32"],unknown:"block"};
  const publication={schema:2,revision:"2026-12-09.2",sites:{},groups:[{...group,enabled:false,egressGuard:guard}]};
  const run=(value:unknown)=>spawnSync("python3",["-c",script],{input:JSON.stringify(value),encoding:"utf8"});
  const disabled=run(publication);
  assert.equal(disabled.status,0,disabled.stderr||disabled.stdout);
  assert.deepEqual(JSON.parse(disabled.stdout).groups[0].egressGuard,guard);
  const enabled=run({...publication,groups:[{...publication.groups[0],enabled:true}]});
  assert.equal(enabled.status,3,enabled.stderr);
  assert.match(enabled.stdout,/cannot enforce egress guards/);
  for(const denyIps of [["8.8.8.8/33"],["fe80::1%en0"],["::ffff:8.8.8.8/80"],["8.8.8.8"," 8.8.8.8 "],null]){
    const malformed=run({...publication,groups:[{...publication.groups[0],egressGuard:{...guard,denyIps}}]});
    assert.equal(malformed.status,3,JSON.stringify(denyIps));
  }
});

const recoveryGroupScript="import copy,hashlib,json,math,re,sys,uuid\n"+macosSiteRulesCore+macosSiteRulesPython+
  "\nBEZ_RECOMMENDED_POLICY={'probeProfiles':{'neutral':{},'claude':{}}}\n";

test("recovery group CRUD refuses non-null guards instead of silently removing them",()=>{
  const script=recoveryGroupScript+
    "\ntry:\n print(json.dumps(site_group_input(json.loads(sys.stdin.read()),'docs',{'fi'})))\nexcept ValueError as error:\n print(str(error))\n sys.exit(3)\n";
  const run=(value:unknown)=>spawnSync("python3",["-c",script],{input:JSON.stringify(value),encoding:"utf8"});
  const {egressGuard,...unguarded}=group;
  for(const enabled of [true,false]){
    for(const guard of [egressGuard,{denyCountries:[],denyIps:["8.8.8.8"],unknown:"block"},{},false,"invalid"]){
      const result=run({...unguarded,enabled,egressGuard:guard});
      assert.equal(result.status,3,result.stderr||result.stdout);
      assert.match(result.stdout,/не поддерживает ограничения выходного IP/);
    }
  }
  for(const raw of [unguarded,{...unguarded,egressGuard:null}]){
    const result=run(raw);
    assert.equal(result.status,0,result.stderr||result.stdout);
    const saved=JSON.parse(result.stdout);
    assert.equal(saved.id,"docs");
    assert.deepEqual(saved.domains,group.domains);
    assert.equal(saved.strategy,group.strategy);
    assert.equal("egressGuard" in saved,false);
  }
});

test("recovery edit preserves an omitted saved guard until it is explicitly disabled",()=>{
  const script=recoveryGroupScript+
    "\nAPP_DIR=None\nold={'sites':{},'groups':[json.loads(sys.stdin.read())]}\nsite_load=lambda _:copy.deepcopy(old)\nsite_available_countries=lambda:{'fi'}\nsite_commit=lambda data,previous:old.update(copy.deepcopy(data))\nsite_groups_payload=lambda:copy.deepcopy(old)\nraw={key:value for key,value in old['groups'][0].items() if key != 'egressGuard'}\nif len(sys.argv)>1:raw['egressGuard']=None\ntry:\n print(json.dumps(site_groups_edit({'action':'save','revision':site_revision(old),'group':raw})))\nexcept ValueError as error:\n print(str(error))\n sys.exit(3)\n";
  const saved={...group,enabled:false};
  const omitted=spawnSync("python3",["-c",script],{input:JSON.stringify(saved),encoding:"utf8"});
  assert.equal(omitted.status,3,omitted.stderr||omitted.stdout);
  assert.match(omitted.stdout,/не поддерживает ограничения выходного IP/);
  const disabled=spawnSync("python3",["-c",script,"disable"],{input:JSON.stringify(saved),encoding:"utf8"});
  assert.equal(disabled.status,0,disabled.stderr||disabled.stdout);
  assert.equal("egressGuard" in JSON.parse(disabled.stdout).groups[0],false);
});
