import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosNetworkIdentityPython, macosRouteHistoryPython } from "../src/macos-route-history.js";
import { macosAutoPython } from "../src/macos-auto.js";
function check(code: string) {
  const r = spawnSync("python3", ["-c", "import sys; exec(sys.stdin.read())"], {
    input: macosNetworkIdentityPython + "\n" + macosRouteHistoryPython + "\n" + code,
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
}
const fixture = String.raw`
NOW=1795500000
CONFIG={"outbounds":[{"tag":"a","protocol":"vless","settings":{"host":"a"}},{"tag":"b","protocol":"vless","settings":{"host":"b"}}]}
REV=route_revisions(CONFIG)
def sample(tag,t,ping,speed,ok=True,status="measured"):
    return {"group":"g","endpoint":tag,"routeRevision":REV[tag],"reachable":ok,"checkedAt":t,"latencyMs":ping,
            "speedCheckedAt":t,"speedMbps":speed,"speedStatus":status,
            "speedProbeBytes":HISTORY_SPEED_BYTES if status=="measured" and finite_positive(speed) else None}
def run(key, t, samples, error=None, changed=False):
    return {"network":{"key":key,"label":key},"startedAt":t,"finishedAt":t,"results":samples,"error":error,"networkChanged":changed}
def legacy():
    return {"runs":[],"daily":{}}
def auto_proposal(strategy,current,samples):
    return None,False
`;
test("same local IP and same service do not identify a Wi-Fi network; USB, SSID and router are separated",()=>check(String.raw`
a=network_fingerprint("wifi","service","en0","192.168.0.1","aa:bb:cc:dd:ee:01","Home")
b=network_fingerprint("wifi","service","en0","192.168.0.1","aa:bb:cc:dd:ee:02","Home")
c=network_fingerprint("wifi","service","en0","192.168.0.1","aa:bb:cc:dd:ee:01","Other")
usb=network_fingerprint("usb","service","en0","192.168.0.1","aa:bb:cc:dd:ee:01","")
assert len({a["key"],b["key"],c["key"],usb["key"]})==4
assert a["key"]==network_fingerprint("wifi","service","en0","192.168.0.254","aa:bb:cc:dd:ee:01","Home")["key"]
assert network_fingerprint("wifi","service","en0","192.168.0.1","","Home")["key"]=="unknown"
assert "Home" not in json.dumps(a) and "aa:bb" not in json.dumps(a)
`));
test("ranking ignores legacy, other networks, failed rounds and changed outbound definitions",()=>check(fixture+String.raw`
h=legacy()
h["runs"]=[run("A",NOW-i*300,[sample("a",NOW-i*300,100,20),sample("b",NOW-i*300,200,3)]) for i in range(1,7)]
h["runs"] += [run("B",NOW,[sample("b",NOW,10,1000)]) for _ in range(15)]
h["runs"] += [run("A",NOW,[sample("b",NOW,1,1000)],changed=True),run("A",NOW,[sample("b",NOW,1,1000)],error="interrupted")]
h["runs"] += [{"results":[sample("b",NOW,1,1000)],"finishedAt":NOW}]
bad=sample("b",NOW,1,1000);bad["routeRevision"]="outdated";h["runs"].append(run("A",NOW,[bad]))
scores=route_history_stats(h,"A",CONFIG,now=NOW)["g"]
assert scores["a"]["speed"]["median"]==20 and scores["b"]["speed"]["median"]==3
assert scores["b"]["observations"]==6
assert not route_history_stats(h,"unknown",CONFIG,now=NOW)
assert route_history_stats(h,"B",CONFIG,now=NOW)["g"]["b"]["speed"]["median"]==1000
`));
test("archive preserves exact weighted scores, timestamps and speed status; legacy averages remain unknown",()=>check(fixture+String.raw`
h=legacy()
h["runs"]=[run("A",NOW-i*1800,[sample("a",NOW-i*1800,100+i,10+i),sample("b",NOW-i*1800,120,None, status=["short","failed","budget"][i%3])]) for i in range(1,20)]
before=route_history_stats(h,"A",CONFIG,now=NOW)
summary={"runs":3,"failedRuns":1,"routes":{"g":{"a":{"samples":3,"succeeded":2,"latencyMs":[100,2],"speedMbps":[20,2]}}}}
for r in h["runs"]: archive_run(summary,r)
h["runs"]=[];h["daily"]={"today":summary}
assert before==route_history_stats(h,"A",CONFIG,now=NOW)
assert summary["unknownRuns"]==3 and daily_for_network(summary,"unknown")["runs"]==3
assert daily_for_network(summary,"A")["runs"]==19
assert daily_for_network(summary)["runs"]==22
row=summary["networks"]["A"]["routes"]["g"]["b"]
assert sum(row["speedStates"].values())==19 and set(row["speedStates"])=={"short","failed","budget"}
assert before["g"]["b"]["speed"]["median"] is None
`));
test("single spike does not win; genuine outage uses fresh reachable candidate; persistent change wins",()=>check(fixture+String.raw`
h=legacy()
for i in range(1,10):
    t=NOW-i*300
    h["runs"].append(run("A",t,[sample("a",t,100,20),sample("b",t,280,5)]))
current=[sample("a",NOW,100,20),sample("b",NOW,30,200)]
stats=route_history_stats(h,"A",CONFIG,current,now=NOW)["g"]
assert history_proposal("maxspeed","a",current,stats)[:2]==(None,False)
assert history_proposal("leastping","a",current,stats)[:2]==(None,False)
current[0]["reachable"]=False
assert history_proposal("maxspeed","a",current,stats)[:2]==("b",True)
h=legacy()
for i in range(1,12):
    t=NOW-i*300
    h["runs"].append(run("A",t,[sample("a",t,270,4),sample("b",t,100,25)]))
current=[sample("a",NOW,270,4),sample("b",NOW,100,25)]
stats=route_history_stats(h,"A",CONFIG,current,now=NOW)["g"]
assert history_proposal("maxspeed","a",current,stats)[:2]==("b",False)
assert history_proposal("leastping","a",current,stats)[:2]==("b",False)
`));
test("recent samples dominate old samples and confidence decays without measurements",()=>check(fixture+String.raw`
h=legacy()
for i in range(40):
    t=NOW-24*3600-i*60
    h["runs"].append(run("A",t,[sample("a",t,500,1)]))
for i in range(6):
    t=NOW-i*300
    h["runs"].append(run("A",t,[sample("a",t,80,30)]))
a=route_history_stats(h,"A",CONFIG,now=NOW)["g"]["a"]
assert a["speed"]["median"]>20 and a["ping"]["median"]<180 and a["speed"]["ready"]
a=route_history_stats(h,"A",CONFIG,now=NOW+24*3600)["g"]["a"]
assert not a["speed"]["ready"]
`));
test("auto loop uses network-scoped ranking rather than the latest speed for ordering",()=>{
  assert.match(macosAutoPython,/route_history_stats\(load_diagnostics_history\(\), generation\[2\]\["key"\]/);
  assert.match(macosAutoPython,/history_proposal\(strategy, active/);
  assert.match(macosAutoPython,/self\.remember_route\(group, target, generation\)/);
});


import { macosBezWebUiPython } from "../src/macos-installer.js";
function checkGenerated(code: string) {
  const r = spawnSync("python3", ["-c", 'import sys; g={"__name__":"bez_test"}; exec(sys.stdin.read(),g)'], {
    input: macosBezWebUiPython(JSON.stringify("https://candidate.invalid"), JSON.stringify("placeholder")) + "\n" + code,
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
}
test("generated dashboard identifies the physical network without helper name collisions",()=>checkGenerated(`
def route_network_command(args, input_text=None):
    if args[0].endswith("scutil") and "Global/IPv4" in input_text:
        return chr(10).join(["PrimaryInterface : en0","PrimaryService : 01234567-89ab-cdef-0123-456789abcdef","Router : 192.168.0.1"])
    if args[0].endswith("scutil") and "Setup:" in input_text:
        return chr(10).join(["Hardware : AirPort","Type : Ethernet","UserDefinedName : Wi-Fi"])
    if args[0].endswith("arp"):
        return "? (192.168.0.1) at aa:bb:cc:dd:ee:01 on en0 ifscope [ethernet]"
    if args[0].endswith("scutil") and "/AirPort" in input_text:
        return "SSID_STR : Home"
    return ""
net=network_context()
assert net["key"]!="unknown" and net["kind"]=="wifi" and net["evidence"]=="ssid+gateway-mac"
`));
test("mixed-network diagnostic scans are excluded from the ranking",()=>checkGenerated(`
with tempfile.TemporaryDirectory() as tmp:
    CONFIG_PATH=Path(tmp)/"config.json"
    CONFIG_PATH.write_text(json.dumps({"outbounds":[{"tag":"a","protocol":"vless"}]}))
    a={"key":"A","label":"A"}; b={"key":"B","label":"B"}
    sequence=iter([a,b,b])
    network_context=lambda:next(sequence)
    store={"runs":[],"daily":{}}
    load_diagnostics_history=lambda:store
    compact_diagnostics=lambda h:False
    save_diagnostics_history=lambda h:None
    def check(samples):
        samples.append({"endpoint":"a","group":"g","reachable":True,"latencyMs":100,"speedMbps":None,"checkedAt":utc_now()})
    try:
        record_diagnostics("manual",check)
        raise AssertionError("mixed run accepted")
    except DiagnosticsInterrupted:
        pass
    run=store["runs"][0]
    assert run["networkChanged"] and run["error"] and run_network(run)["key"]=="unknown"
    assert run["results"][0]["routeRevision"]
`));
test("emergency selection prefers a fresh reachable candidate over stale high speed",()=>checkGenerated(`
auto=EndpointAuto()
auto.probes.ports={"a":1,"b":2,"c":3}
g=("auto",json.dumps({}),{"key":"A"})
groups={"g":["a","b","c"]}
samples={"g":[{"endpoint":"a","reachable":False,"latencyMs":None},{"endpoint":"b","reachable":True,"latencyMs":100},{"endpoint":"c","reachable":False,"latencyMs":None}]}
current={"g":"a"}; policies={"g":{"selector":[],"fallbackTag":"a"}}
ranking={"g":{"b":{"speed":{"score":1}},"c":{"speed":{"score":999}}}}
require_auto_generation=lambda x:None
routing_targets=lambda group:("a","a")
auto_curl=lambda *args:(None,0,0,0)
auto_runtime_port=lambda *args:28108
calls=[]
auto.confirm_route=lambda group,target,previous,*args:calls.append((group,target,previous)) or True
append_auto_heal_log=lambda *args:None
save_auto_heal_state=lambda:None
handled=auto.recover_failed_routes(g,"maxspeed",groups,samples,current,policies,{},ranking)
assert handled=={"g"} and calls==[("g","b","a")] and current["g"]=="b"
assert auto.decisions["g"]["urgent"] and auto.decisions["g"]["status"]=="switched"
`));


const adaptiveFixture = fixture + String.raw`
def metric_series(values, step=300, start=None, tag="a"):
    start = NOW - (len(values)-1)*step if start is None else start
    return {"runs":[run("A",start+i*step,[sample(tag,start+i*step,ping,speed)]) for i,(ping,speed) in enumerate(values)],"daily":{}}
def ranked(history, tag="a", now=NOW):
    return route_history_stats(history,"A",CONFIG,now=now)["g"][tag]
`;

test("a confirmed regime change overcomes dense recent history in three independent rounds",()=>check(fixture+String.raw`
for fresh in (1,2,3,4):
    h=legacy()
    for i in range(60):
        t=NOW-fresh*300-i*60
        h["runs"].append(run("A",t,[sample("a",t,100,25),sample("b",t,300,5)]))
    for i in reversed(range(fresh)):
        t=NOW-i*300
        h["runs"].append(run("A",t,[sample("a",t,300,5),sample("b",t,100,25)]))
    ranking=route_history_stats(h,"A",CONFIG,now=NOW)["g"]
    current=[sample("a",NOW,300,5),sample("b",NOW,100,25)]
    if fresh<3:
        assert ranking["a"]["speed"]["regimeSince"] is None
        assert ranking["b"]["speed"]["regimeSince"] is None
        assert history_proposal("maxspeed","a",current,ranking)[:2]==(None,False)
    else:
        for tag,ping,speed in (("a",300,5),("b",100,25)):
            assert ranking[tag]["ping"]["median"]==ping
            assert ranking[tag]["speed"]["median"]==speed
            assert ranking[tag]["speed"]["regimeSince"]==NOW-(fresh-1)*300
            assert ranking[tag]["speed"]["currentRegimeCount"]==fresh
        assert ranking["a"]["speed"]["regimeChange"]=="degraded"
        assert ranking["b"]["speed"]["regimeChange"]=="improved"
        assert history_proposal("maxspeed","a",current,ranking)[:2]==("b",False)
        assert history_proposal("leastping","a",current,ranking)[:2]==("b",False)
`));

test("one or two blips and alternating values cannot create a new regime",()=>check(adaptiveFixture+String.raw`
stable=[(100,20)]*12
for extra in ([(100,2000)],[(100,2000)]*2,[(100,2000)]*2+[(100,20)],[(100,2000),(100,20)]*6):
    row=ranked(metric_series(stable+extra))
    assert row["speed"]["regimeSince"] is None
    assert row["speed"]["median"]==20
    if extra[-1][1]==20:
        assert row["speed"]["pendingChange"] is None
two=ranked(metric_series(stable+[(100,2000)]*2))
assert two["speed"]["pendingChange"]["count"]==2
`));

test("noisy baselines need a change beyond their normal variability",()=>check(adaptiveFixture+String.raw`
noise=[(40,5),(100,30),(220,60)]*4
row=ranked(metric_series(noise+[(220,60)]*3))
assert row["ping"]["regimeSince"] is None and row["speed"]["regimeSince"] is None
row=ranked(metric_series(noise+[(1000,250)]*3))
assert row["ping"]["regimeChange"]=="degraded" and row["speed"]["regimeChange"]=="improved"
assert row["ping"]["currentRegimeCount"]==3 and row["speed"]["currentRegimeCount"]==3
`));

test("duplicate and dense same-minute measurements do not create independent confidence",()=>check(adaptiveFixture+String.raw`
h=legacy()
for delta in (10,10,10,15,20,25,30,35,40,45,50):
    t=NOW-60+delta
    h["runs"].append(run("A",t,[sample("a",t,100,20)]))
row=ranked(h)
assert row["speed"]["currentRegimeCount"]==1 and row["speed"]["effectiveN"]==1
assert not row["speed"]["ready"] and not row["ping"]["ready"]
h=legacy()
for t in (NOW-61,NOW-60,NOW-59):
    h["runs"].append(run("A",t,[sample("a",t,100,20)]))
assert not ranked(h)["speed"]["ready"]
h=metric_series([(100,20)]*8)
before=ranked(h)
sample_now=h["runs"][-1]["results"][0]
after=route_history_stats(h,"A",CONFIG,[sample_now],now=NOW)["g"]["a"]
assert before["speed"]==after["speed"] and before["ping"]==after["ping"]
`));

test("regime detection is unchanged by archive order, replay and serialization",()=>check(adaptiveFixture+String.raw`
import copy, random
h=metric_series([(100,20)]*12+[(300,5)]*9+[(100,20)]*4)
h["runs"].extend(copy.deepcopy(h["runs"][-2:]))
before=route_history_stats(h,"A",CONFIG,now=NOW)
random.Random(42).shuffle(h["runs"])
assert before==route_history_stats(h,"A",CONFIG,now=NOW)
summary={"runs":0,"failedRuns":0,"routes":{}}
for r in reversed(h["runs"]): archive_run(summary,r)
archived=json.loads(json.dumps({"runs":[],"daily":{"today":summary}}))
assert before==route_history_stats(archived,"A",CONFIG,now=NOW)
assert before["g"]["a"]["speed"]["regimeChange"]=="improved"
assert before["g"]["a"]["speed"]["currentRegimeCount"]==4
`));

test("speed and latency changes are independent and incomplete tests never invent speed",()=>check(adaptiveFixture+String.raw`
h=metric_series([(100,20)]*12+[(100,5)]*3)
row=ranked(h)
assert row["speed"]["regimeChange"]=="degraded" and row["ping"]["regimeSince"] is None
h=metric_series([(100,20)]*12+[(300,20)]*3)
row=ranked(h)
assert row["ping"]["regimeChange"]=="degraded" and row["speed"]["regimeSince"] is None
h=metric_series([(100,20)]*12,start=NOW-15*300)
for i,state in enumerate(("budget","short","failed")):
    t=NOW-(2-i)*300
    item=sample("a",t,100,999,status=state)
    item["speedEstimateMbps"]=999
    h["runs"].append(run("A",t,[item]))
row=ranked(h)
assert row["speed"]["regimeSince"] is None and row["speed"]["median"]==20
assert row["speed"]["currentRegimeCount"]==12 and row["speed"]["lastMeasuredAt"]==NOW-4*300
# A failed transfer interrupts otherwise high numeric observations.
h=metric_series([(100,20)]*12+[(100,100)]*2,start=NOW-17*300)
t=NOW-2*300
h["runs"].append(run("A",t,[sample("a",t,100,None,status="failed")]))
h["runs"].append(run("A",NOW,[sample("a",NOW,100,100)]))
row=ranked(h)
assert row["speed"]["regimeSince"] is None and row["speed"]["pendingChange"]["count"]==1
`));

test("three confirmations must span time and remain close enough to describe one change",()=>check(adaptiveFixture+String.raw`
for times,expected in (((NOW-60,NOW-30,NOW),False),((NOW-120,NOW-60,NOW),True),((NOW-5000,NOW-2500,NOW),False)):
    h=metric_series([(100,20)]*12,start=times[0]-12*300)
    for t in times:
        h["runs"].append(run("A",t,[sample("a",t,100,100)]))
    row=ranked(h)
    assert bool(row["speed"]["regimeSince"])==expected, (times,row["speed"])
`));

test("long measurement gaps start fresh evidence without claiming a quality change",()=>check(adaptiveFixture+String.raw`
h=metric_series([(100,20)]*12,start=NOW-10*3600)
h["runs"].append(run("A",NOW,[sample("a",NOW,300,5)]))
row=ranked(h)
assert row["speed"]["regimeSince"]==NOW and row["speed"]["regimeReason"]=="long-pause"
assert row["speed"]["regimeChange"] is None and row["speed"]["currentRegimeCount"]==1
assert not row["speed"]["ready"]
h=metric_series([(100,20)]*12)
row=ranked(h,now=NOW+1801)
assert not row["speed"]["fresh"] and not row["speed"]["ready"]
`));


test("pending changes expire without new evidence while confirmed boundaries remain",()=>check(adaptiveFixture+String.raw`
h=metric_series([(100,20)]*12+[(100,100)]*2)
row=ranked(h)
assert row["speed"]["pendingChange"]["count"]==2
later=ranked(h,now=NOW+1801)
assert later["speed"]["pendingChange"] is None and later["speed"]["regimeSince"] is None
h=metric_series([(100,20)]*12+[(100,100)]*3)
row=ranked(h)
later=ranked(h,now=NOW+1801)
assert later["speed"]["regimeSince"]==row["speed"]["regimeSince"]
assert later["speed"]["regimeChange"]==row["speed"]["regimeChange"]
`));

test("a fresh hourly observation can use prior hourly support without stale confidence",()=>check(adaptiveFixture+String.raw`
h=metric_series([(100,20)]*3,step=3600)
row=ranked(h)
assert row["speed"]["ready"] and row["ping"]["ready"]
assert row["speed"]["fresh"] and row["speed"]["currentRegimeCount"]==3
later=ranked(h,now=NOW+1801)
assert not later["speed"]["ready"]
`));


test("Auto speed history uses the same complete 1 MiB transfer size as its probes",()=>{
  const size = macosAutoPython.match(/^AUTO_SPEED_BYTES = (\d+)$/m);
  assert.ok(size, "Auto probe size must be explicit for the history cohort");
  check("assert HISTORY_SPEED_BYTES == " + Number(size[1]));
});
test("larger manual transfers and unknown sizes stay archived without changing Auto speed evidence",()=>check(adaptiveFixture+String.raw`
h=metric_series([(100,20)]*12,start=NOW-15*300)
baseline=ranked(h)
for i,size in enumerate((4*HISTORY_SPEED_BYTES,4*HISTORY_SPEED_BYTES,4*HISTORY_SPEED_BYTES,None)):
    t=NOW-(3-i)*300
    item=sample("a",t,100,2000)
    item["speedProbeBytes"]=size
    h["runs"].append(run("A",t,[item]))
row=ranked(h)
assert row["speed"]["score"]==baseline["speed"]["score"]
assert row["speed"]["regimeSince"] is None and row["speed"]["currentRegimeCount"]==12
assert row["speed"]["measurementBytes"]==HISTORY_SPEED_BYTES
assert row["lastSpeedMeasured"]==baseline["lastSpeedMeasured"]
full=metric_series([(100,2000)]*3)
for r in full["runs"]:
    r["results"][0]["speedProbeBytes"]=4*HISTORY_SPEED_BYTES
row=ranked(full)
assert not row["speed"]["ready"] and row["speed"]["median"] is None and row["lastSpeedMeasured"]==0
summary={"runs":0,"failedRuns":0,"routes":{}}
for r in h["runs"]: archive_run(summary,r)
archived={"runs":[],"daily":{"today":summary}}
assert route_history_stats(h,"A",CONFIG,now=NOW)==route_history_stats(archived,"A",CONFIG,now=NOW)
observations=summary["networks"]["A"]["routes"]["g"]["a"]["observations"]
assert sum(1 for obs in observations if obs[7]==4*HISTORY_SPEED_BYTES and obs[4]==2000)==3
`));

test("failures cannot bridge a long gap in successful numeric measurements",()=>check(adaptiveFixture+String.raw`
h=metric_series([(100,100)]*40,step=60,start=NOW-8*3600)
for i in range(40):
    t=NOW-7*3600+i*600
    h["runs"].append(run("A",t,[sample("a",t,100,None,status="failed")]))
for t in (NOW-300,NOW):
    h["runs"].append(run("A",t,[sample("a",t,100,5)]))
row=ranked(h)
assert row["speed"]["median"]==5 and row["speed"]["currentRegimeCount"]==2
assert row["speed"]["regimeSince"]==NOW-300 and row["speed"]["regimeReason"]=="long-pause"
assert row["speed"]["regimeChange"] is None
`));


test("status restores archived ranking on restart, in manual mode and with Xray stopped", () => checkGenerated(String.raw`
with tempfile.TemporaryDirectory() as directory:
    APP_DIR = Path(directory)
    CONFIG_PATH = APP_DIR / "config.json"
    BASE_CONFIG_PATH = APP_DIR / "config-base.json"
    ENDPOINT_STATE = APP_DIR / "endpoint"
    DIAGNOSTICS_HISTORY_PATH = APP_DIR / "history.json"
    net = {"key":"A","label":"Wi-Fi A","path":"path-A"}
    config = {"outbounds":[{"tag":"a","protocol":"vless","settings":{"marker":"current"}}]}
    CONFIG_PATH.write_text(json.dumps(config))
    BASE_CONFIG_PATH.write_text(json.dumps(config))
    revision = route_revisions(config)["a"]
    old = time.time() - 2*86400
    def run(key, stamp, route_revision, ping):
        when = datetime.fromtimestamp(stamp, timezone.utc).isoformat()
        return {"id":key + str(stamp), "network":{"key":key}, "finishedAt":when, "results":[{
            "group":"group","endpoint":"a","reachable":True,"checkedAt":when,"latencyMs":ping,
            "speedStatus":"measured","speedCheckedAt":when,"speedMbps":20,"speedProbeBytes":1048576,
            "routeRevision":route_revision}]}
    saved = {"runs":[],"daily":{}}
    day = datetime.fromtimestamp(old).date().isoformat()
    saved["daily"][day] = {"routes":{},"runs":0,"failedRuns":0}
    for entry in (run("A",old,revision,120), run("B",old,revision,9), run("A",old,"old-revision",1)):
        archive_run(saved["daily"][day],entry)
    DIAGNOSTICS_HISTORY_PATH.write_text(json.dumps(saved))
    state = {"running":False}
    is_running = lambda:state["running"]
    smart_dns_state = lambda running:{"configured":False,"running":False}
    vpn_state = lambda:{"running":False}
    active_endpoints = lambda *args:{}
    active_proxy_state = lambda *args:None
    proxy_mode_state = lambda:None
    network_context = lambda:dict(net)
    auto_heal_settings = lambda:{"enabled":True}
    def view():
        return status_payload()["routeHistory"]
    calls = []
    calculate = route_history_stats
    def counted(*args, **kwargs):
        calls.append(1)
        return calculate(*args, **kwargs)
    route_history_stats = counted
    result = view()
    assert math.isclose(result["ranking"]["group"]["a"]["ping"]["median"],120), result
    assert not result["ranking"]["group"]["a"]["ping"]["ready"]
    assert result["rankingSource"]=="history" and not result["decisions"] and not result["probePlan"]
    assert result["ranking"]["group"]["a"]["observations"]==1
    assert view()["ranking"]==result["ranking"] and len(calls)==1
    state["running"]=True
    ENDPOINT_STATE.write_text("a")
    assert view()["rankingSource"]=="history" and len(calls)==1
    DIAGNOSTICS_HISTORY["runs"].insert(0,run("A",time.time(),revision,80))
    save_diagnostics_history(DIAGNOSTICS_HISTORY)
    assert view()["ranking"]["group"]["a"]["observations"]==2 and len(calls)==2
    # After a quiet period the same saved observations are re-scored on read.
    wall = time.time
    time.time = lambda: wall() + HISTORY_FRESH_SECONDS + 31
    assert not view()["ranking"]["group"]["a"]["ping"]["fresh"] and len(calls)==3
    time.time = wall
    net["key"]="B"
    assert math.isclose(view()["ranking"]["group"]["a"]["ping"]["median"],9)
    net["key"]="unknown"
    assert not view()["ranking"] and view()["rankingSource"]=="unknown-network"
    net["key"]="A"
    config["outbounds"][0]["settings"]["marker"]="replacement"
    CONFIG_PATH.write_text(json.dumps(config))
    assert not view()["ranking"] and view()["rankingSource"]=="empty"
`));

test("status scopes in-flight Auto values to current path, config and endpoint selection", () => checkGenerated(String.raw`
with tempfile.TemporaryDirectory() as directory:
    APP_DIR=Path(directory)
    CONFIG_PATH=APP_DIR/"config.json"
    BASE_CONFIG_PATH=APP_DIR/"config-base.json"
    ENDPOINT_STATE=APP_DIR/"endpoint"
    DIAGNOSTICS_HISTORY={"runs":[],"daily":{}}
    runtime={"outbounds":[{"tag":"a","protocol":"vless"}]}
    CONFIG_PATH.write_text(json.dumps(runtime))
    BASE_CONFIG_PATH.write_text(json.dumps(runtime))
    ENDPOINT_STATE.write_text("auto-maxspeed")
    net={"key":"A","label":"Wi-Fi A","path":"wifi-one"}
    active={"running":True,"enabled":True}
    is_running=lambda:active["running"]
    smart_dns_state=lambda running:{"configured":False,"running":False}
    vpn_state=lambda:{"running":False}
    active_endpoints=lambda *args:{}
    active_proxy_state=lambda *args:None
    proxy_mode_state=lambda:None
    auto_heal_settings=lambda:{"enabled":active["enabled"]}
    network_context=lambda:dict(net)
    ENDPOINT_AUTO.generation=(("auto","auto-maxspeed"),CONFIG_PATH.read_bytes(),dict(net))
    ENDPOINT_AUTO.ranking_network="A"
    ENDPOINT_AUTO.ranking={"g":{"a":{"observations":1}}}
    ENDPOINT_AUTO.decisions={"g":{"status":"hold"}}
    ENDPOINT_AUTO.probe_plan_network="A"
    ENDPOINT_AUTO.probe_plan={"selected":1}
    DIAGNOSTICS_STATE.update({"running":True,"source":"maxspeed"})
    def view(): return status_payload()["routeHistory"]
    result=view()
    assert result["rankingSource"]=="checking" and result["ranking"] and result["decisions"] and result["probePlan"]
    net["path"]="wifi-two"
    result=view()
    assert not result["ranking"] and not result["decisions"] and not result["probePlan"]
    net["path"]="wifi-one"
    ENDPOINT_STATE.write_text("a")
    assert not view()["ranking"] and not view()["decisions"]
    ENDPOINT_STATE.write_text("auto-maxspeed")
    active["enabled"]=False
    assert not view()["ranking"]
    active["enabled"]=True
    CONFIG_PATH.write_text(json.dumps({**runtime,"edited":True}))
    assert not view()["ranking"]
`));

test("completed Auto report survives restart, new in-flight scan and archive compaction without crossing scopes",()=>checkGenerated(String.raw`
with tempfile.TemporaryDirectory() as directory:
    APP_DIR=Path(directory)
    CONFIG_PATH=APP_DIR/"config.json"
    DIAGNOSTICS_HISTORY_PATH=APP_DIR/"history.json"
    DIAGNOSTICS_LEGACY_PATH=APP_DIR/"legacy.json"
    DIAGNOSTICS_HISTORY=None
    runtime={"outbounds":[{"tag":"a","protocol":"vless","settings":{"host":"a"}}],
             "routing":{"rules":[{"domain":["domain:example.org"],"balancerTag":"g"}],
                        "balancers":[{"tag":"g","selector":["a"],"fallbackTag":"a"}]}}
    CONFIG_PATH.write_text(json.dumps(runtime))
    net={"key":"A","label":"Wi-Fi A","path":"path-A"}
    network_context=lambda:dict(net)
    def report():
        return {"scope":auto_result_scope("maxspeed",runtime,net),
                "decisions":{"g":{"active":"a","status":"hold","reason":"good"}},
                "probePlan":{"selected":1,"attempted":1,"groups":{"g":[{"endpoint":"a","role":"active"}]}}}
    def scan(samples):
        samples.append({"endpoint":"a","group":"g","reachable":True,"latencyMs":100,
                        "speedMbps":20,"speedStatus":"measured","speedProbeBytes":HISTORY_SPEED_BYTES,"checkedAt":utc_now()})
        return report()
    record_diagnostics("maxspeed",scan,{"state":"measured"})
    h=load_diagnostics_history()
    persisted=h["runs"][0]["autoResult"]
    assert persisted["decisions"]["g"]["status"]=="hold" and persisted["finishedAt"]
    # Simulate a fresh process. History on disk is authoritative.
    ENDPOINT_AUTO.reset()
    DIAGNOSTICS_HISTORY=None
    loaded=load_diagnostics_history()
    generation=(("auto","auto-maxspeed"),CONFIG_PATH.read_bytes(),dict(net))
    view=dashboard_route_history(loaded,net,runtime,generation)
    assert view["decisionSource"]=="saved" and view["decisionAt"]==persisted["finishedAt"]
    assert view["decisions"]==persisted["decisions"] and view["probePlan"]==persisted["probePlan"]
    ENDPOINT_AUTO.generation=generation
    ENDPOINT_AUTO.ranking_network="A"
    ENDPOINT_AUTO.decisions={}
    ENDPOINT_AUTO.probe_plan={}
    DIAGNOSTICS_STATE.update({"running":True,"source":"maxspeed"})
    view=dashboard_route_history(loaded,net,runtime,generation)
    assert view["autoChecking"] and view["decisions"]==persisted["decisions"]
    # A changed fallback merely restores a different selected route; the
    # report is historical and must survive that normal configuration update.
    changed=copy.deepcopy(runtime)
    changed["routing"]["balancers"][0]["fallbackTag"]="b"
    assert latest_auto_result(loaded,net,changed,"maxspeed")==persisted
    changed["outbounds"][0]["settings"]["host"]="replacement"
    assert latest_auto_result(loaded,net,changed,"maxspeed") is None
    assert latest_auto_result(loaded,{**net,"key":"B"},runtime,"maxspeed") is None
    assert latest_auto_result(loaded,{**net,"path":"other"},runtime,"maxspeed") is None
    assert latest_auto_result(loaded,net,runtime,"leastping") is None
    assert latest_auto_result(loaded,net,runtime,None) is None
    # Archive retains the newest result even if older runs are folded after it.
    day={"runs":0,"failedRuns":0,"routes":{}}
    archive_run(day,loaded["runs"][0])
    older=copy.deepcopy(loaded["runs"][0])
    older["autoResult"]["finishedAt"]="2020-01-01T00:00:00Z"
    older["autoResult"]["decisions"]["g"]["status"]="rollback"
    archive_run(day,older)
    archived={"runs":[],"daily":{"today":day}}
    assert latest_auto_result(archived,net,runtime,"maxspeed")==persisted
    interrupted=copy.deepcopy(loaded["runs"][0])
    interrupted["error"]="interrupted"
    interrupted["autoResult"]["finishedAt"]="2099-01-01T00:00:00Z"
    interrupted["autoResult"]["decisions"]["g"]["status"]="unavailable"
    archive_run(day,interrupted)
    assert latest_auto_result(archived,net,runtime,"maxspeed")==persisted
    record_diagnostics("manual",scan)
    assert "autoResult" not in load_diagnostics_history()["runs"][0]
    DIAGNOSTICS_STATE.update({"running":False,"source":None})
`));
