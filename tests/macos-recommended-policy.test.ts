import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { bezGroupRoutePresets } from "../src/bez-group-presets.js";
import { embeddedBezPublication, loadBezPublication, bezPublicationSchema, macosRecommendationSyncShell, macosRecommendedPolicyPython } from "../src/bez-recommended-policy.js";
test("ChatGPT Sites ships as a sticky auto suffix",()=>{
 const policy=embeddedBezPublication();
 const ai=policy.groups.find(g=>g.id==="bez-ai-us")!;
 assert.ok(ai.domains.includes("chatgpt.site"));
 assert.ok(bezGroupRoutePresets.find(p=>p.id===ai.id)!.domainSelectors.includes("domain:chatgpt.site"));
 assert.equal(ai.country,"auto");
 assert.equal(ai.selection?.affinity,"egress-ip");
});
test("recommended policy preserves local edits and deletion tombstones",()=>{
 const r=spawnSync("python3",["-c","import json\n"+macosRecommendedPolicyPython+String.raw`
base={"sites":{"a.test":"proxy"},"groups":[{"id":"a","country":"us","domains":["video.test"],"minSpeedMbps":5},{"id":"b","country":"auto","domains":["news.test"]}]}
raw={"schema":2,"siteOverrides":{},"groupOverrides":{}}
old=bez_policy_merge(base,raw)
desired=copy.deepcopy(old);desired["sites"]["a.test"]="direct";desired["groups"][0]["country"]="fi";desired["groups"].pop()
desired["groups"].append({"id":"c","country":"auto","domains":["mine.test"]})
delta=bez_policy_edit(base,raw,old,desired)
assert bez_policy_merge(base,delta)==desired
assert delta["groupOverrides"]["a"]=={"owned":False,"values":{"country":"fi"}}
assert delta["groupOverrides"]["b"]["deleted"] is True
nextbase=copy.deepcopy(base);nextbase["groups"][0]["domains"].append("cdn.video.test");nextbase["groups"][0]["minSpeedMbps"]=15
nextbase["sites"]["b.test"]="proxy"
v=bez_policy_merge(nextbase,delta)
assert v["sites"]=={"a.test":"direct","b.test":"proxy"}
assert v["groups"][0]["country"]=="fi" and v["groups"][0]["minSpeedMbps"]==15
assert v["groups"][0]["domains"]==["video.test","cdn.video.test"]
assert [g["id"] for g in v["groups"]]==["a","c"]
without={"sites":{},"groups":[]}
old=bez_policy_merge(without,delta);desired=copy.deepcopy(old);desired["sites"]["other.test"]="proxy"
d=bez_policy_edit(without,delta,old,desired)
assert d["groupOverrides"]["b"]["deleted"] is True
assert bez_policy_merge(nextbase,d)["groups"][0]["country"]=="fi"
old=bez_policy_merge(nextbase,d);desired=copy.deepcopy(old);desired["groups"][0]["country"]="us"
d=bez_policy_edit(nextbase,d,old,desired)
assert "a" not in d["groupOverrides"]
legacy={"sites":{"a.test":"direct"},"groups":[{"id":"legacy","domains":["mine.test"]}]}
assert bez_policy_merge(base,legacy)["sites"]["a.test"]=="direct"
assert any(g["id"]=="legacy" for g in bez_policy_merge(base,legacy)["groups"])
`],{encoding:"utf8",timeout:10000});
 assert.equal(r.status,0,r.stderr);
});

test("publication is schema limited and updates without changing the client version",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"bez-publication-"));const path=join(dir,"policy.json");
 try {
   const embedded=embeddedBezPublication();
   assert.deepEqual(await loadBezPublication(path),embedded);
   const next={...embedded,revision:"2099-01-01.1",groups:embedded.groups.map((group,index)=>index?group:{...group,minSpeedMbps:15})};
   writeFileSync(path,JSON.stringify(next));
   assert.deepEqual(await loadBezPublication(path),next);
   assert.equal(bezPublicationSchema.safeParse({...next,token:"forbidden"}).success,false);
   assert.equal(bezPublicationSchema.safeParse({...next,sites:{"127.0.0.1":"proxy"}}).success,false);
   assert.equal(bezPublicationSchema.safeParse({...next,sites:{"private.lan":"proxy"}}).success,false);
   writeFileSync(path,JSON.stringify({...embedded,groups:next.groups}));
   await assert.rejects(()=>loadBezPublication(path),/revision increment/);
 } finally {rmSync(dir,{recursive:true,force:true});}
});
test("a fresh publication inherits only unedited values and never steals a personal domain",()=>{
 const r=spawnSync("python3",["-c","import json,tempfile\nfrom pathlib import Path\n"+macosRecommendedPolicyPython+String.raw`
with tempfile.TemporaryDirectory() as d:
    directory=Path(d)
    base=bez_policy_defaults()
    one={"id":"123abc123abc","name":"Video","domains":["video.test","private.test"],"country":"fi","strategy":"maxspeed","maxLatencyMs":None,"minSpeedMbps":5}
    local={**one,"id":"abc123abc123","name":"Local","domains":["private.test"],"country":"auto"}
    (directory/"site-routing.json").write_text(json.dumps({"sites":{},"groups":[local]}))
    update={**base,"revision":"2099-01-01.1","groups":[one]}
    candidate,kind=bez_prepare_policy_update(directory,update)
    assert kind=="sites" and candidate==update
    merged=bez_policy_merge(candidate,bez_policy_local(directory))
    assert merged["groups"][0]["domains"]==["video.test"]
    assert merged["groups"][1]==local
    (directory/"recommended-policy.json").write_text(json.dumps(candidate))
    assert bez_prepare_policy_update(directory,base)==(None,"none")
    assert bez_prepare_policy_update(directory,candidate)==(None,"none")
    try:bez_prepare_policy_update(directory,{**candidate,"sites":{"b.test":"direct"}});assert False
    except ValueError:pass
    try:bez_prepare_policy_update(directory,{**candidate,"token":"forbidden"});assert False
    except ValueError:pass
    newer=copy.deepcopy(candidate);newer["revision"]="2099-01-01.2";newer["groups"][0]["minSpeedMbps"]=15
    assert bez_prepare_policy_update(directory,newer)[1]=="none"
`],{encoding:"utf8",timeout:10000});assert.equal(r.status,0,r.stderr);
});

test("policy sync shares the route refresh transaction and restores previous cache after failure",()=>{
 const dir=mkdtempSync(join(tmpdir(),"bez-sync-"));const path=join(dir,"response.json");
 try{
   const base=embeddedBezPublication(), next={...base,revision:"2099-01-01.1",sites:{"video.test":"proxy" as const}};
   writeFileSync(path,JSON.stringify({bezRecommendations:next}));
   const setup=[
    "set -euo pipefail", "BEZ_PYTHON=/usr/bin/python3", "APP_DIR="+JSON.stringify(dir), "BASE_URL=https://example.invalid", "CONFIG_TOKEN=fixture",
    "installed() { return 0; }","bundle_mode() { return 1; }",
    "panel_curl() { local dst; while (($#)); do if [[ $1 == -o ]]; then dst=$2;shift 2;else shift;fi;done;cp "+JSON.stringify(path)+" \"$dst\"; }",
    "routes_refresh_bez() { printf '%s\\n' \"$1\" >> \"$APP_DIR/refresh.log\"; if [[ -e \"$APP_DIR/fail\" ]]; then rm \"$APP_DIR/fail\";return 1;fi; }"
   ].join("\n");
   const invoke=()=>spawnSync("/bin/bash",["-c",setup+"\n"+macosRecommendationSyncShell+"\nrecommended_policy_sync"],{encoding:"utf8",timeout:15000});
   let out=invoke();assert.equal(out.status,0,out.stderr);
   assert.deepEqual(JSON.parse(readFileSync(join(dir,"recommended-policy.json"),"utf8")),next);
   assert.equal(readFileSync(join(dir,"refresh.log"),"utf8"),"sites\n");
   out=invoke();assert.equal(out.status,0,out.stderr);
   assert.equal(readFileSync(join(dir,"refresh.log"),"utf8"),"sites\n");
   writeFileSync(path,JSON.stringify({bezRecommendations:{...next,revision:"2099-01-01.2",sites:{"video.test":"direct"}}}));
   writeFileSync(join(dir,"fail"),"");
   out=invoke();assert.notEqual(out.status,0);
   assert.deepEqual(JSON.parse(readFileSync(join(dir,"recommended-policy.json"),"utf8")),next);
   assert.equal(readFileSync(join(dir,"refresh.log"),"utf8"),"sites\nsites\nsites\n");
 }finally{rmSync(dir,{recursive:true,force:true});}
});

test("schema1 migration preserves thresholds, user-owned domains and disabled generic state",()=>{
 const r=spawnSync("python3",["-c","import json\n"+macosRecommendedPolicyPython+String.raw`
old={"schema":1,"revision":"2026-11-25.2","sites":{},"groups":[{"id":"123abc123abc","name":"Personal","domains":["chatgpt.com"],"country":"auto","strategy":"maxspeed","maxLatencyMs":None,"minSpeedMbps":None}],"ai":{"country":"auto","maxLatencyMs":850,"minSpeedMbps":0}}
new=bez_publication_validate(old)
assert new["schema"]==2 and "ai" not in new
assert next(g for g in new["groups"] if g["id"]=="bez-ai-us")["minSpeedMbps"] is None
assert sum("chatgpt.com" in g["domains"] for g in new["groups"])==1
base=bez_policy_base()
raw={"schema":2,"siteOverrides":{},"groupOverrides":{}}
previous=bez_policy_merge(base,raw)
desired=copy.deepcopy(previous);desired["groups"][0]["enabled"]=False
state=bez_policy_edit(base,raw,previous,desired)
assert bez_policy_refresh_kind(previous,desired)=="routes"
assert bez_policy_merge(base,state)["groups"][0]["enabled"] is False
desired["groups"].pop(0)
deleted=bez_policy_edit(base,state,bez_policy_merge(base,state),desired)
key=previous["groups"][0]["id"]
assert deleted["groupOverrides"][key]["deleted"] is True
assert deleted["groupOverrides"][key]["values"]["domains"]==previous["groups"][0]["domains"]
assert not any(g["id"]==key for g in bez_policy_merge(base,deleted)["groups"])
`],{encoding:"utf8",timeout:10000});
 assert.equal(r.status,0,r.stderr);
});
