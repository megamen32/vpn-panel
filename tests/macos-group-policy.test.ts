import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const harness = String.raw`
import tempfile
tmp=tempfile.TemporaryDirectory(); APP_DIR=Path(tmp.name)
config={"outbounds":[{"tag":t,"protocol":"vless"} for t in ("us","fi")],"routing":{"balancers":[]}}
net={"key":"wifi","path":"p"}
group=AI_SERVICE_GROUP
rules={"country":"us","strategy":"leastping","check":"chatgpt","maxLatencyMs":850,"minSpeedMbps":5}
# Exercise the production exact-tag lookup for both a preset alias and an ordinary group.
site_load=lambda directory:{"sites":{},"groups":[{"id":group.removeprefix("bez-user-"),"name":"Quality fixture",
    "routingTag":group,"enabled":True,"domains":["example.org"],**rules}]}
country_route_map=lambda cfg:{"us":"us","fi":"fi"}
auto_probe_transport=lambda:"socks"
auto_heal_settings=lambda:{"enabled":True,"intervalSeconds":300,"speedLimitMiBPerHour":0}
auto=EndpointAuto(); auto.probes.ports={"us":1,"fi":2}
lat={1:849,2:100}; rates={1:5.1,2:100}; allowance=[True]
active=["fi"]; moves=[]; budget=[]; downloads=[]; checked=[]; transfer_sizes={}
def head(port,url,codes):
    checked.append((port,url))
    return lat[port]
auto_head_latency=head
auto_budget_slot=lambda:budget.append(1) or allowance[0]
stream_speed=lambda port,size:(downloads.append(port) or rates[port],transfer_sizes.get(port,size) if rates[port] else 0)
routing_targets=lambda g:(active[0],active[0])
require_auto_generation=lambda generation:None
def promote(group,tag,*args):
    moves.append(tag);active[0]=tag;return True
auto.confirm_route=promote
auto.remember_route=lambda *args:None
append_auto_heal_log=lambda *args:None
save_auto_heal_state=lambda:None
report_auto_samples=lambda *args:None
load_diagnostics_history=lambda:{"runs":[],"daily":{}}
route_history_stats=lambda *args,**kwargs:{}
def measure(groups,rows):
    rows.extend({"endpoint":tag,"group":g,"reachable":True,"latencyMs":lat[auto.probes.ports[tag]],"serviceLatencyMs":lat[auto.probes.ports[tag]],
                 "speedMbps":None,"checkedAt":utc_now()} for g,tags in groups.items() for tag in tags)
auto.measure=measure
clock=[100.];time.monotonic=lambda:clock[0]
def scan(strategy="leastping"):
    config["routing"]["balancers"]=[{"tag":group,"selector":["us","fi"],"fallbackTag":"fi"}]
    generation=(("auto","auto-"+strategy),json.dumps(config).encode(),dict(net))
    rows=[];auto.round(generation,strategy,{group:["us","fi"]},{},rows);clock[0]+=300
    return auto.decisions[group],rows
`;
function check(code: string, groupTag = "bez-ai-us") {
  const result=spawnSync("python3",["-c",'import sys;exec(sys.stdin.read(),{"__name__":"bez_test"})'],{
    input:macosBezWebUiPython(JSON.stringify("https://candidate.invalid"),JSON.stringify("placeholder"))+harness+"\ngroup="+JSON.stringify(groupTag)+"\n"+code,
    encoding:"utf8",timeout:20000});
  assert.equal(result.status,0,result.stderr);
}
for (const [label, groupTag] of [["AI preset", "bez-ai-us"], ["ordinary ChatGPT group", "bez-user-chatgpt-copy"]]) {
test(label+" accepts a slower qualifying US and rejects equality at both configured thresholds with two independent rounds",()=>check(String.raw`
decision,_=scan(); assert not moves and decision["status"]=="confirm-next"
decision,_=scan(); assert moves==["us"] and decision["qualityPolicy"]["country"]=="us" and decision["strategy"]=="leastping"
for bound in ("latency","speed"):
    auto.reset();active[0]="us";moves.clear()
    lat[1]=850 if bound=="latency" else 200
    rates[1]=5 if bound=="speed" else 10
    decision,_=scan(); assert not moves,(bound,decision)
    decision,_=scan(); assert moves==["fi"],(bound,decision,moves)
rules.update(maxLatencyMs=90,minSpeedMbps=120);auto.reset();active[0]="fi";moves.clear()
scan();scan();assert moves==[]
`,groupTag));
test(label+" keeps missing or partial transfer unknown; quota and network scope apply to one-shot probes even for Auto Ping",()=>check(String.raw`
allowance[0]=False
d,_=scan();d,_=scan()
assert moves==[] and downloads==[] and budget and d["qualityPolicy"]["evidence"]["us"]["state"]=="unknown",d
allowance[0]=True
d,rows=scan();assert downloads and sum(r.get("speedTotalProbeBytes",0) for r in rows)>0
scan(); assert moves==["us"]
n=len(downloads);scan();assert len(downloads)==n
net["path"]="usb";scan();assert len(downloads)>n
for transferred in (0,AUTO_SPEED_BYTES//2):
    rates[1]=10;transfer_sizes[1]=transferred;auto.reset();active[0]="fi";moves.clear()
    d,_=scan();d,_=scan()
    assert moves==[] and d["qualityPolicy"]["evidence"]["us"]["state"]=="unknown",(transferred,d)
transfer_sizes.clear()
rates[1]=None; auto.reset(); active[0]="fi";moves.clear()
d,_=scan();d,_=scan()
assert moves==[] and d["qualityPolicy"]["evidence"]["us"]["state"]=="unknown"
`,groupTag));
}
test("custom groups apply their own strategy and neutral witness without contacting user domains",()=>check(String.raw`
group="bez-user-0123456789ab";rules.update(check="neutral",country="fi",strategy="leastping",maxLatencyMs=400,minSpeedMbps=None)
active[0]="us";lat[1]=50;lat[2]=300
d,rows=scan("maxspeed");assert active[0]=="us" and d["strategy"]=="leastping" and downloads==[1],(d,downloads)
assert next(row for row in rows if row["endpoint"]=="us")["speedSource"]=="active-observation"
d,rows=scan("maxspeed");assert moves==["fi"] and downloads==[1,2],(d,downloads)
assert next(row for row in rows if row["endpoint"]=="fi")["speedSource"]=="active-observation"
assert checked and all(url=="https://www.gstatic.com/generate_204" for _,url in checked),checked
`));

test("custom speed under global ping compares real full samples and respects quota; group latency checks are shared only for identical witnesses and tags",()=>check(String.raw`
group="bez-user-0123456789ab";rules.update(check="neutral",country="auto",strategy="maxspeed",maxLatencyMs=None,minSpeedMbps=None)
active[0]="us";lat[1]=50;lat[2]=300; rates[1]=8;rates[2]=30
allowance[0]=False
d,_=scan("leastping");assert not downloads and not moves and d["strategy"]=="maxspeed"
allowance[0]=True
d,rows=scan("leastping");assert d["status"]=="confirm-next" and {r["speedMbps"] for r in rows}=={8,30},(rows,d)
d,rows=scan("leastping");assert moves==["fi"] and d["comparison"]["kind"]=="speed" and d["comparison"]["passed"]
auto=EndpointAuto();auto.probes.ports={"us":1};calls=[]
def measure_once(g,tag,port):
    calls.append((g,tag));return {"endpoint":tag,"group":g,"latencyMs":120}
auto_measure=measure_once
rows=[];groups=["bez-user-0123456789ab","bez-user-abcdef123456",AI_SERVICE_GROUP]
auto.measure({g:["us"] for g in groups},rows)
assert len(calls)==2 and [r["group"] for r in rows]==groups
`));

test("service checks are data-driven for user groups and use the same promotion guard",()=>check(String.raw`
group="bez-user-0123456789ab"
rules.update(check="youtube",country="fi",strategy="leastping",maxLatencyMs=400,minSpeedMbps=None)
active[0]="us";lat[1]=50;lat[2]=300
assert group_service_profile(group)["url"]=="https://www.youtube.com/robots.txt"
assert auto_witness(group)[0]==AUTO_NEUTRAL_URL
d,_=scan("leastping");assert d["status"]=="confirm-next",d
d,_=scan("leastping");assert moves==["fi"],d
assert checked and any(url=="https://www.youtube.com/robots.txt" for _,url in checked)
rules["check"]="chatgpt"
assert group_service_profile(group)["url"]==group_service_profile(AI_SERVICE_GROUP)["url"]
rules["check"]="neutral"
assert group_service_profile(group) is None
`));
