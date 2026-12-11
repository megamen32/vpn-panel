import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const fixture = String.raw`
import uuid
state = {"running":True,"connection":"socks","profile":"custom","routingRevision":"1","smartDns":{"perService":False},
         "proxy":{"socks":"127.0.0.1:28108","http":"127.0.0.1:28109"},
         "endpoint":{"mode":"auto","strategy":"maxspeed","selected":"auto-maxspeed","active":{"g":"a"}},
         "routeHistory":{"network":{"key":"home","path":"wifi"},"decisionAt":utc_now(),"decisions":{"g":{"status":"hold"}},
             "ranking":{"g":{t:{m:{"ready":True,"score":100} for m in ("speed","ping")} for t in ("a","b")}}}}
steps=[]; runs=[]; probes=[]; enabled=[True]
status_payload=lambda:copy.deepcopy(state)
auto_heal_settings=lambda:{"enabled":enabled[0]}
def choose(args):
    steps.append(tuple(args))
    assert args[0]=="connection"
    state["connection"]=args[1]
    state["running"]=args[1]!="off"
    state["routingRevision"]=str(int(state["routingRevision"])+1)
run_cli=choose
def row(key="socks", ok=True, ms=200, code=None):
    return {"id":key,"state":"ok" if ok else "limited" if code else "error","httpCode":200 if ok else code,"totalMs":ms}
def probe(s):
    probes.append(s["connection"])
    return readings.pop(0)
def read_path(key="socks",ok=True,ms=200,code=None):
    return {"path":row(key,ok,ms,code)}
def local_problem():
    return {"path":row("smart_dns",False),"socks":row(),"upstream":row("upstream"),"smartDnsActive":True}
REAL_QUICK_PROBE=quick_probe
quick_probe=probe
def run_auto(status):
    runs.append(1)
    state["endpoint"]["active"]["g"]="b"
    state["routeHistory"]["decisionAt"]=utc_now()
    state["routeHistory"]["decisions"]={"g":{"status":"switched","active":"a","candidate":"b","reason":"Подтверждено"}}
    return {"status":"healthy","finishedAt":state["routeHistory"]["decisionAt"],"decisions":state["routeHistory"]["decisions"]}
quick_run_auto=run_auto
def click(key=None):
    return quick_setup(key or str(uuid.uuid4()))
`;

function check(body: string) {
  const code = macosBezWebUiPython(JSON.stringify("https://candidate.invalid"), JSON.stringify("placeholder")) + fixture + body;
  const result = spawnSync("python3", ["-c",'import sys; exec(sys.stdin.read(),{"__name__":"bez_test"})'],
    {input:code, encoding:"utf8",timeout:20000});
  assert.equal(result.status,0,result.stderr);
}

test("one click keeps a healthy proven route, runs the selected optimizer for historical improvement or missing evidence, and reports the completed result", () => check(String.raw`
for mode in ("local","http","vpn","socks","smart-dns"):
    state["connection"]=mode; readings=[read_path()]
    assert click()["outcome"]=="healthy" and not runs and not steps and not readings
state["connection"]="socks"
state["routeHistory"]["ranking"]["g"]["b"]["speed"]["score"]=175
readings=[read_path(),read_path()]
result=click()
assert result["outcome"]=="repaired" and result["auto"]["decisions"]["g"]["candidate"]=="b" and not steps
assert len(runs)==1 and not readings and state["profile"]=="custom"
state["routeHistory"]["ranking"]={}
readings=[read_path(),read_path()]
click(); assert len(runs)==2
`));

test("confirmed shared failure runs route recovery on Smart DNS with no transport mutation and never promotes an unsuccessful service check to success", () => check(String.raw`
state["connection"]="smart-dns"
readings=[read_path("smart_dns",False),read_path("smart_dns",False),read_path("smart_dns",False)]
result=click()
assert len(runs)==1 and not steps and result["outcome"]=="limited" and result["auto"]["finishedAt"] and not readings
`));

test("two isolated failures repair the actual path immediately, verify it, retain the manual pin and replay the cached outcome", () => check(String.raw`
state["connection"]="smart-dns"; state["endpoint"]["mode"]="manual"
readings=[local_problem(),local_problem(),read_path()]
key=str(uuid.uuid4())
result=click(key)
assert result["outcome"]=="repaired" and result["transportChanged"] and steps==[("connection","socks")] and not runs
assert click(key)==result and not readings and len(steps)==1
`));

test("ambiguous controls never auto-change transport; failure after applying SOCKS rolls back, and physical/routing changes supersede pending repair", () => check(String.raw`
state["connection"]="smart-dns"; state["endpoint"]["mode"]="manual"; enabled[0]=False
for field in ("socks","upstream"):
    q=local_problem(); q[field]=row(field,False,code=403)
    readings=[q,q]; assert click()["outcome"]=="limited" and not steps
q=local_problem()
readings=[q,read_path("smart_dns")]
assert click()["outcome"]=="healthy" and not steps
readings=[q,q,read_path("socks",False)]
assert click()["outcome"]=="failed" and state["connection"]=="smart-dns" and steps==[("connection","socks"),("connection","smart-dns")]
steps.clear()
def moved(s):
    if len(readings)==1: state["routeHistory"]["network"]["path"]="usb"
    return readings.pop(0)
quick_probe=moved; readings=[q,q]
assert click()["outcome"]=="changed" and not steps and not runs
`));

test("paused and pinned clients still verify connectivity without route mutation; starting from off preserves the profile and rolls back total failure", () => check(String.raw`
for paused in (False,True):
    state["endpoint"]["mode"]="auto" if paused else "manual"; enabled[0]=not paused
    readings=[read_path(ok=False),read_path(ok=False)]
    out=click()
    assert out["outcome"]=="limited" and not runs and not steps and not readings
state.update(running=False,connection="off")
state["smartDns"]["configured"]=False
readings=[read_path("smart_dns",False),read_path("socks")]
assert click()["outcome"]=="repaired" and steps==[("connection","smart-dns"),("connection","socks")] and state["profile"]=="custom"
steps.clear()
state.update(running=False,connection="off")
readings=[read_path("smart_dns",False),read_path("socks",False)]
assert click()["outcome"]=="failed" and steps[-1]==("connection","off") and state["profile"]=="custom"
`));

test("quick action reuses only a newly completed scoped report, verifies optimizer completion, and does not deadlock the CLI lock", () => {
 const code=macosBezWebUiPython(JSON.stringify("https://candidate.invalid"),JSON.stringify("placeholder"))+String.raw`
s={"running":True,"connection":"socks","profile":"smart","routingRevision":"1",
   "endpoint":{"mode":"auto","selected":"auto-maxspeed","active":{"g":"a"}},
   "routeHistory":{"network":{"key":"home","path":"wifi"},"decisionAt":"old","decisionSource":"saved","decisions":{"old":{}}}}
state=copy.deepcopy(s)
auto_heal_settings=lambda:{"enabled":True}
status_payload=lambda:copy.deepcopy(state)
DIAGNOSTICS_STATE["queued"]=False
calls=[];finish=[False]
def actual(force):
    calls.append(force)
    assert COMMAND_LOCK.acquire(blocking=False)
    COMMAND_LOCK.release()
    if finish[0]:
        state["routeHistory"].update(decisionAt="new",decisions={"g":{"status":"hold"}})
    AUTO_HEAL_RUN_LOCK.release()
    return {"state":{"status":"healthy"}}
run_auto_heal_check=actual
assert quick_run_auto(s)["status"]=="incomplete" and calls==[True]
finish[0]=True
out=quick_run_auto(s)
assert out["finishedAt"]=="new" and out["decisions"]=={"g":{"status":"hold"}} and calls==[True,True]
out=quick_run_auto(s)
assert out["finishedAt"]=="new" and len(calls)==2
state["routeHistory"]["network"]["path"]="usb"
assert quick_run_auto(s)["status"]=="changed" and len(calls)==2
`;
 const result=spawnSync("python3",["-c",'import sys;exec(sys.stdin.read(),{"__name__":"bez_test"})'],{input:code,encoding:"utf8",timeout:10000});
 assert.equal(result.status,0,result.stderr);
});

test("quick action verifies every active group without depending on ChatGPT",()=>check(String.raw`
config={"routing":{"balancers":[{"tag":"bez-user-0123456789ab","selector":["a"],"fallbackTag":"a"},{"tag":"bez-user-abcdef123456","selector":["b"],"fallbackTag":"b"}],
"rules":[{"balancerTag":"bez-user-0123456789ab"},{"balancerTag":"bez-user-abcdef123456"}]},
"inbounds":[{"tag":"bez-canary-bez-user-0123456789ab","port":71},{"tag":"bez-canary-bez-user-abcdef123456","port":72}],
"outbounds":[{"tag":"a","protocol":"vless"},{"tag":"b","protocol":"vless"}]}
# Subscription config has no runtime canary inbounds.
config_data=lambda:{**config,"inbounds":[]}
live_config_dir=tempfile.TemporaryDirectory()
CONFIG_PATH=Path(live_config_dir.name)/"config.json"
CONFIG_PATH.write_text(json.dumps(config))
site_load=lambda d:{"sites":{},"groups":[]}
site_group_preferences=lambda group:{"country":"auto","check":"youtube"} if group.endswith("9ab") else {"country":"auto","check":"neutral"}
site_result=lambda host,data:{"route":"proxy","target":"bez-user-0123456789ab"} if host=="www.youtube.com" else {"route":"direct"}
calls=[]
auto_head_latency=lambda port,url,codes: (calls.append((port,url)) or (200 if port==71 else None))
compare_probe=lambda key,label,opts,url=None,accepted=None:{"state":"ok","httpCode":200,"totalMs":200}
# The earlier fixture replaces quick_probe; exercise the original function
# directly from a separately captured definition below.
q=REAL_QUICK_PROBE(state)
assert len(q["groups"])==2 and not quick_good(q) and not quick_fast(q),q
assert {port for port,url in calls}=={71,72} and not any("chatgpt" in url for _,url in calls)
assert not q["systemPathVerified"] and q["expectedCodes"]==[200] # explicit SOCKS is not a system-path proof
vpn_state={**state,"connection":"vpn"}
assert REAL_QUICK_PROBE(vpn_state)["systemPathVerified"]
auto_head_latency=lambda port,url,codes:200
q=REAL_QUICK_PROBE(state)
assert quick_good(q) and quick_fast(q)
site_result=lambda host,data:{"route":"direct"}
compare_probe=lambda key,label,opts,url=None,accepted=None:{"state":"ok","httpCode":204,"totalMs":200}
q=REAL_QUICK_PROBE(state)
assert not q["systemPathVerified"] and q["expectedCodes"]==[204] and quick_good(q)
q.update(smartDnsActive=True,path={"state":"error","httpCode":None},socks={"state":"ok","httpCode":204},upstream={"state":"ok"})
assert not quick_isolated(q)
`));
