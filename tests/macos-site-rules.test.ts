import { macosRecommendedPolicyPython } from "../src/bez-recommended-policy.js";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosSiteRulesCore, macosSiteRulesPython } from "../src/macos-site-rules.js";
const base = String.raw`
import copy, json, tempfile, hashlib, uuid, math, re, os, subprocess
from pathlib import Path
from urllib.parse import urlsplit
config={"outbounds":[{"tag":"de1","protocol":"vless"},{"tag":"fi1","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],
"routing":{"balancers":[{"tag":"bez-de","selector":["de1"],"fallbackTag":"fi1","strategy":{"type":"leastPing"}}],
"rules":[{"domain":["domain:parent.test"],"balancerTag":"bez-de"},{"outboundTag":"direct","network":"tcp,udp"}]}}
def country_route_map(c):return {"de1":"de","fi1":"fi"}
def config_data():return copy.deepcopy(config)
def atomic_json(p,v):p.write_text(json.dumps(v))
def run_cli(args):pass
def is_running():return False
tmp=tempfile.TemporaryDirectory(); APP_DIR=Path(tmp.name);CONFIG_PATH=APP_DIR/"config.json";CONFIG_PATH.write_text(json.dumps(config))
`;
function check(script:string) {
  const r=spawnSync("python3",["-c",base+"\n"+macosRecommendedPolicyPython+"\nBEZ_RECOMMENDED_POLICY[\"groups\"]=[]\n"+macosSiteRulesCore+"\n"+macosSiteRulesPython+"\n"+script],{encoding:"utf8"});
  assert.equal(r.status,0,r.stderr);
}
test("a normal site rule accepts a URL and IDN, edits one host, and restores inherited routing",()=>check(String.raw`
assert site_host("https://ПРИМЕР.РФ/foo?q=1")=="xn--e1afmkfd.xn--p1ai"
for value in ("http://user:pass@ok.test","*.com","127.0.0.1","foo.local","javascript:foo","example.test:99/no"):
    try:site_host(value);assert False,value
    except ValueError:pass
assert site_edit({"address":"sub.parent.test","action":"check"})["route"]=="proxy"
assert site_edit({"address":"https://sub.parent.test/path","action":"direct"})["route"]=="direct"
assert site_edit({"address":"sub.parent.test","action":"default"})["route"]=="proxy"
`));
test("groups produce real balancers, longest suffix applies, exact site overrides win, stale edits and duplicates rejected",()=>check(String.raw`
def group(name,domain):
 return {"name":name,"domains":[domain],"country":"fi","strategy":"maxspeed","maxLatencyMs":850,"minSpeedMbps":5}
g=site_groups_payload()
one=site_groups_edit({"action":"save","revision":g["revision"],"group":group("Видео","video.test")})
try:site_groups_edit({"action":"save","revision":g["revision"],"group":group("Games","games.test")});assert False
except ValueError:pass
two=site_groups_edit({"action":"save","revision":one["revision"],"group":group("Live","live.video.test")})
try:site_groups_edit({"action":"save","revision":two["revision"],"group":group("Повтор","live.video.test")});assert False
except ValueError:pass
groupid=two["groups"][-1]["id"]
assert site_edit({"action":"check","address":"cdn.live.video.test"})["group"]=="Live"
assert site_edit({"action":"direct","address":"https://cdn.live.video.test/watch?q=1"})["source"]=="site"
again=site_edit({"action":"default","address":"cdn.live.video.test"})
assert again["group"]=="Live" and again["source"]=="group" and again["route"]=="proxy"
site_edit({"action":"direct","address":"cdn.live.video.test"})
state=site_load(APP_DIR);out=copy.deepcopy(config); overlay=site_materialize(out,state,"bez-de")
assert overlay[0]["outboundTag"]=="direct" and overlay[0]["domain"]==["full:cdn.live.video.test"]
assert overlay[1]["balancerTag"]=="bez-user-"+groupid and overlay[1]["domain"]==["domain:live.video.test"]
bal=out["routing"]["balancers"][-1];assert bal["fallbackTag"]=="fi1" and "de1" in bal["selector"]
assert site_group_preferences("bez-user-"+groupid)["minSpeedMbps"]==5
deleted=site_groups_edit({"action":"delete","revision":site_groups_payload()["revision"],"id":groupid})
assert site_edit({"action":"check","address":"other.live.video.test"})["target"]=="bez-de"
assert site_edit({"action":"check","address":"cdn.live.video.test"})["route"]=="direct"
`));
test("failed activation restores the former rules on disk and refreshes the old runtime",()=>check(String.raw`
site_edit({"action":"direct","address":"saved.test"})
old=site_load(APP_DIR);calls=[]
def run_cli(args):
 calls.append(args)
 if len(calls)==1:raise RuntimeError("refresh failed")
try:site_edit({"action":"proxy","address":"saved.test"});assert False
except RuntimeError:pass
assert site_load(APP_DIR)==old and len(calls)==2
`));

test("domain-first Xray routing shows the named group before deferred IP rules, while IPOnDemand stays conditional",()=>check(String.raw`
config["bezPolicy"]={"schema":1,"groups":[{"id":"bez-ai-us","routingTag":"bez-ai-us","name":"Работа","domains":["chatgpt.com"]}]}
for mode in ("IPIfNonMatch","AsIs","IPOnDemand"):
    config["routing"]["domainStrategy"]=mode
    config["routing"]["rules"]=[{"ip":["10.0.0.0/8"],"outboundTag":"direct"},
        {"domain":["domain:chatgpt.com"],"balancerTag":"bez-ai-us"},
        {"domain":["domain:youtube.com"],"balancerTag":"bez-de"},{"outboundTag":"direct","network":"tcp,udp"}]
    CONFIG_PATH.write_text(json.dumps(config))
    result=site_edit({"action":"check","address":"https://chatgpt.com/path"})
    if mode=="IPOnDemand":
        assert result["route"]=="conditional" and result["candidate"]=="bez-ai-us", result
    else:
        assert result["route"]=="proxy" and result["group"]=="Работа" and result["target"]=="bez-ai-us",result
        assert site_edit({"action":"check","address":"youtube.com"})["group"]=="Основной маршрут"
        assert site_edit({"action":"check","address":"unlisted.test"})["route"]=="direct"
`));

test("portable import and reset validate data and retain rollback-compatible state",()=>check(String.raw`
base=site_groups_payload()
policy={"schema":1,"sites":{"example.test":"direct"},"groups":[{"id":"abcabcabcabc","enabled":True,"name":"Video","domains":["video.test"],"country":"auto","strategy":"maxspeed","maxLatencyMs":None,"minSpeedMbps":5}]}
saved=site_groups_edit({"action":"import-policy","revision":base["revision"],"policy":policy})
assert saved["portablePolicy"]==policy
raw=json.loads((APP_DIR/"site-routing.json").read_text())
assert raw["schema"]==2 and raw["sites"]==policy["sites"] and raw["groups"]==policy["groups"]
try:
    site_groups_edit({"action":"import-policy","revision":saved["revision"],"policy":{**policy,"token":"secret"}})
    assert False
except ValueError:pass
reset=site_groups_edit({"action":"reset-policy","revision":saved["revision"]})
assert reset["groups"]==[] and reset["portablePolicy"]["sites"]=={}
raw=json.loads((APP_DIR/"site-routing.json").read_text())
assert raw["siteOverrides"]=={}
assert raw["groupOverrides"]["abcabcabcabc"]["deleted"] is True
assert site_result("video.test",site_load(APP_DIR))["target"]=="bez-de"
`));

test("ordinary presets toggle and delete through the legacy API without implicit direct or widened exact domains",()=>check(String.raw`
preset={"id":"bez-ai-us","routingTag":"bez-ai-us","enabled":True,"name":"Работа","domains":["chatgpt.com","cdn.workos.com"],"country":"auto","strategy":"maxspeed","check":"neutral","maxLatencyMs":850,"minSpeedMbps":5}
BEZ_RECOMMENDED_POLICY["groups"]=[preset]
config["bezPolicy"]={"schema":1,"groups":[preset]}
config["routing"]["balancers"].append({"tag":"bez-ai-us","selector":["de1","fi1"],"fallbackTag":"de1"})
config["routing"]["rules"].insert(0,{"domain":["domain:chatgpt.com","full:cdn.workos.com"],"balancerTag":"bez-ai-us"})
CONFIG_PATH.write_text(json.dumps(config))
calls=[]
def run_cli(args):calls.append(args)
current=site_groups_payload()
off=site_groups_edit({"action":"save","revision":current["revision"],"group":{**preset,"enabled":False}})
assert site_load(APP_DIR)["groups"][0]["enabled"] is False
assert site_group_preferences("bez-ai-us") is None
assert calls, "enabled changes must activate the new config"
assert site_result("chatgpt.com",site_load(APP_DIR))["target"]=="bez-de"
assert site_result("cdn.workos.com",site_load(APP_DIR))["target"]=="bez-de"
assert site_result("sub.cdn.workos.com",site_load(APP_DIR))["route"]=="direct"
out=copy.deepcopy(config);overlay=site_materialize(out,site_load(APP_DIR),"bez-de")
assert not any(g["tag"]=="bez-ai-us" for g in out["routing"]["balancers"])
assert {tuple(r["domain"]):r["balancerTag"] for r in overlay}=={("domain:chatgpt.com",):"bez-de",("full:cdn.workos.com",):"bez-de"}
on=site_groups_edit({"action":"save","revision":off["revision"],"group":preset})
out=copy.deepcopy(config);overlay=site_materialize(out,site_load(APP_DIR),"bez-de")
assert any(g["tag"]=="bez-ai-us" for g in out["routing"]["balancers"])
assert {tuple(r["domain"]):r["balancerTag"] for r in overlay}[("full:cdn.workos.com",)]=="bez-ai-us"
deleted=site_groups_edit({"action":"delete","revision":on["revision"],"id":"bez-ai-us"})
assert not deleted["groups"]
assert site_group_metadata()["bez-ai-us"]["name"]=="Работа"
assert site_group_metadata()["bez-ai-us"]["enabled"] is False
out=copy.deepcopy(config);overlay=site_materialize(out,site_load(APP_DIR),"bez-de")
assert all(r["balancerTag"]=="bez-de" for r in overlay)
`));

test("import and reset retain removed custom memberships as main-route tombstones",()=>check(String.raw`
state=site_groups_payload()
group={"name":"Работа","domains":["work.test"],"country":"auto","strategy":"maxspeed"}
saved=site_groups_edit({"action":"save","revision":state["revision"],"group":group})
groupid=saved["groups"][0]["id"]
empty={"schema":1,"sites":{},"groups":[]}
imported=site_groups_edit({"action":"import-policy","revision":saved["revision"],"policy":empty})
assert not imported["groups"]
assert site_result("work.test",site_load(APP_DIR))["target"]=="bez-de"
reset=site_groups_edit({"action":"reset-policy","revision":imported["revision"]})
assert not reset["groups"]
raw=json.loads((APP_DIR/"site-routing.json").read_text())
assert raw["groupOverrides"][groupid]["deleted"] is True
assert site_group_metadata()["bez-user-"+groupid]["name"]=="Работа"
out=copy.deepcopy(config);overlay=site_materialize(out,site_load(APP_DIR),"bez-de")
assert overlay==[{"type":"field","ruleTag":"bez-de-work.test","domain":["domain:work.test"],"balancerTag":"bez-de"}]
replacement=site_groups_edit({"action":"save","revision":reset["revision"],"group":{**group,"name":"Новая группа"}})
newid=replacement["groups"][0]["id"]
out=copy.deepcopy(config);overlay=site_materialize(out,site_load(APP_DIR),"bez-de")
assert len(overlay)==1 and overlay[0]["balancerTag"]=="bez-user-"+newid
assert site_result("work.test",site_load(APP_DIR))["group"]=="Новая группа"
`));
