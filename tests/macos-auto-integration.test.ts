import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const generated = () => macosBezWebUiPython(JSON.stringify("https://candidate.invalid"), JSON.stringify("placeholder"));
function check(code: string) {
  const result = spawnSync("python3", ["-c", 'import sys; g={"__name__":"bez_test"}; exec(sys.stdin.read(),g)'], {
    input: generated() + "\n" + code, encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
}

test("interrupted rollback failure survives wrapper, disable and state restoration until verified healthy", () => check(String.raw`
save_auto_heal_state=lambda:None
auto_heal_payload=lambda:copy.deepcopy(AUTO_HEAL_STATE)
auto_heal_settings=lambda:{"enabled":False}
def interrupted(force):
    raise DiagnosticsInterrupted()
ENDPOINT_AUTO.tick=interrupted
ENDPOINT_AUTO.rollback_failed=True
AUTO_HEAL_RUN_LOCK.acquire()
state=run_auto_heal_check(False)
assert state["status"]=="error" and state["lastRollbackError"]
warning=state["lastRollbackError"]
ENDPOINT_AUTO.rollback_failed=False
ENDPOINT_AUTO.tick=lambda force:AUTO_HEAL_STATE.update({"status":"disabled"})
AUTO_HEAL_RUN_LOCK.acquire()
state=run_auto_heal_check(False)
assert state["status"]=="disabled" and state["lastRollbackError"]==warning
with tempfile.TemporaryDirectory() as directory:
    AUTO_HEAL_STATE_PATH=Path(directory)/"state.json"
    AUTO_HEAL_STATE_PATH.write_text(json.dumps({"status":"disabled","lastRollbackError":warning}))
    AUTO_HEAL_STATE["lastRollbackError"]=None
    restore_auto_heal_state()
    assert AUTO_HEAL_STATE["lastRollbackError"]==warning
ENDPOINT_AUTO.tick=lambda force:AUTO_HEAL_STATE.update({"status":"healthy"})
AUTO_HEAL_RUN_LOCK.acquire()
state=run_auto_heal_check(False)
assert state["lastRollbackError"] is None
`));

test("clean interruption after disabling Auto reports disabled immediately", () => check(String.raw`
save_auto_heal_state=lambda:None
auto_heal_payload=lambda:copy.deepcopy(AUTO_HEAL_STATE)
auto_heal_settings=lambda:{"enabled":False}
def interrupted(force):
    raise DiagnosticsInterrupted()
ENDPOINT_AUTO.tick=interrupted
ENDPOINT_AUTO.rollback_failed=False
AUTO_HEAL_RUN_LOCK.acquire()
state=run_auto_heal_check(False)
assert state["status"]=="disabled" and not state["healing"]
assert AUTO_HEAL_RUN_LOCK.acquire(blocking=False)
AUTO_HEAL_RUN_LOCK.release()
`));

test("diagnostics counts every repeated download while deduplicating shared route copies", () => check(String.raw`
size=1048576
a={"endpoint":"a","group":"g","speedMbps":10,"speedStatus":"measured","speedProbeBytes":size,"speedTotalProbeBytes":3*size}
b={"endpoint":"b","group":"g","speedMbps":20,"speedStatus":"measured","speedProbeBytes":size,"speedTotalProbeBytes":2*size}
run={"source":"maxspeed","results":[a,{**a,"group":"h"},b]}
add_speed_summary(run)
assert run["speedTransferBytes"]==5*size,run
assert run["speedCount"]==2
for sample in run["results"]:
    sample.pop("speedTotalProbeBytes")
add_speed_summary(run)
assert run["speedTransferBytes"]==2*size
`));

test("history analytics preserves cooldown, evidence and actual minute samples without connecting gaps", () => {
  const python = generated();
  const start = python.indexOf("const historyView = {");
  const end = python.indexOf('document.getElementById("history-group").addEventListener',start);
  assert.ok(start >= 0 && end > start);
  const source = python.slice(start,end);
  const nodes = new Map<string,any>();
  function node(tag:string):any {
    return {tag,textContent:"",children:[],dataset:{},style:{},attrs:{},className:"",
      classList:{add(){},toggle(){}},
      append(...items:any[]){this.children.push(...items)},
      replaceChildren(...items:any[]){this.children=items},
      setAttribute(k:string,v:string){this.attrs[k]=v}
    };
  }
  const document = {createElement:node,createElementNS:(_:string,tag:string)=>node(tag),
    getElementById(id:string){if(!nodes.has(id))nodes.set(id,node("div"));return nodes.get(id)}};
  const rows = {
    a:{endpoint:"a",reliability:0,ping:{median:100,tail:200,score:120,ready:true},speed:{median:20,tail:8,score:16,ready:true}},
    b:{endpoint:"b",reliability:1,ping:{median:200,tail:800,score:320,ready:true},speed:{median:12,score:12,ready:true}},
    c:{endpoint:"c",reliability:null,ping:{median:null,score:null},speed:{median:90,score:90,ready:false,fresh:false}}
  };
  const c:any = {document,rows};
  runInNewContext(source+"\n"+[
    "result = {ordered:historySortRows(rows,'auto','maxspeed').map(r=>r.endpoint),ping:historySortRows(rows,'ping','leastping').map(r=>r.endpoint),max:historyScale(Object.values(rows),'ping')};",
    "historyDecision({decisions:{g:{status:'cooldown',reason:'Проверка отложена',candidate:'b',retryAt:'2026-11-24T00:00:00Z'}}},'g','a');",
    "historyPlan({probePlan:{selected:3,attempted:3,comparisonReused:true,groups:{g:[{endpoint:'a',role:'active'}]}}},'g');",
    "historyEvidence({ping:{median:100,ready:true,currentRegimeCount:3,lastMeasuredAt:1795478400},speed:{median:20,score:20,ready:true,regimeSince:1795478400,regimeChange:'improved'}});",
    "zero=historyMetricCell(rows.a,'reliability',100);",
    "missing=historyMetricCell(rows.c,'reliability',100);",
    "plot=historyPlot([[1000,10],[1060,20],[3000,30]],'Скорость','Мбит/с','#abc',900,4000);",
  ].join("\n"),c);
  assert.equal(c.result.ordered.join(","),"a,b,c");
  assert.equal(c.result.ping.join(","),"a,b,c");
  assert.equal(c.result.max,1000);
  const dump=(v:unknown)=>JSON.stringify(v);
  assert.match(dump(nodes.get("history-decision")),/Повторная проверка после/);
  assert.match(dump(nodes.get("history-plan")),/свежая контрольная пара/);
  assert.match(dump(nodes.get("history-evidence-body")),/Новый уровень качества/);
  assert.doesNotMatch(dump(nodes.get("history-evidence-body")),/Invalid Date/);
  assert.match(dump(c.zero),/"width":"0%"/);
  assert.match(dump(c.missing),/Нет данных/);
  const path=c.plot.children[1].children.find((n:any)=>n.tag==="path");
  assert.equal((path.attrs.d.match(/M /g)||[]).length,2,"no interpolation across a missing interval");
});

test("history charts use only matching physical network and outbound revisions, and only comparable complete speeds", () => check(String.raw`
now=1795540000
cfg={"outbounds":[{"tag":"a","protocol":"vless","settings":{"host":"a"}}]}
rev=route_revisions(cfg)["a"]
def sample(t, ping, speed, size=1048576, revision=rev, group="g", ok=True):
    return {"group":group,"endpoint":"a","checkedAt":t,"speedCheckedAt":t,"reachable":ok,
            "latencyMs":ping,"speedMbps":speed,"speedStatus":"measured" if speed is not None else "unmeasured",
            "speedProbeBytes":size,"routeRevision":revision}
def run(key,t,rows,error=None):
    return {"network":{"key":key},"finishedAt":t,"results":rows,"error":error}
h={"runs":[
    run("A",now-60,[sample(now-60,100,20)]),
    run("A",now-180,[sample(now-180,200,80,4194304)]),
    run("A",now-300,[sample(now-300,300,None,ok=False)]),
    run("B",now-420,[sample(now-420,1,999)]),
    run("A",now-540,[sample(now-540,1,999,revision="old")]),
    run("A",now-660,[sample(now-660,1,999,group="other")]),
    run("A",now-780,[sample(now-780,1,999)],"interrupted"),
    run("A",now-7*3600,[sample(now-7*3600,400,4)])
],"daily":{}}
archive={"runs":0,"failedRuns":0,"routes":{}}
archive_run(archive,run("A",now-900,[sample(now-900,150,15)]))
h["daily"]["yesterday"]=archive
s=route_history_series(h,"A",cfg,"g","a",6,now)
assert [v for _,v in s["ping"]]==[150,200,100],s
assert [v for _,v in s["speed"]]==[15,20],s
assert any(v==0 for _,v in s["reach"]),s
long=route_history_series(h,"A",cfg,"g","a",24,now)
assert [v for _,v in long["speed"]]==[4,15,20],long
assert not route_history_series(h,"unknown",cfg,"g","a",6,now)["ping"]
assert not route_history_series(h,"A",cfg,"g","missing",6,now)["speed"]
`));

test("24 hour Auto activity uses the physical network, known byte counts and completed switch reports", () => check(String.raw`
now=200000
def auto_run(age, key="wifi", source="maxspeed", **fields):
    return {"network":{"key":key}, "source":source, "finishedAt":now-age, **fields}
switched={"decisions":{"main":{"status":"switched","urgent":True},"ai":{"status":"hold"}}}
history={"runs":[auto_run(1,speedTransferBytes=2048,autoResult=switched),auto_run(3,error="stopped",speedTransferBytes=128),
                 auto_run(10,source="leastping",autoResult={"decisions":{"main":{"status":"hold"}}}),
                 auto_run(86400,speedTransferBytes=32),auto_run(86401,speedTransferBytes=999),
                 auto_run(-1),auto_run(10,key="usb"),auto_run(10,networkChanged=True),
                 auto_run(12,source="manual"),auto_run(20,autoResult={})]}
actual=auto_day_activity(history,"wifi",now)
assert actual=={"rounds":5,"errors":1,"bytes":2208,"bytesKnown":4,"reports":2,"switches":1,"emergency":1},actual
assert auto_day_activity(history,"unknown",now) is None
assert auto_day_activity({}, "usb",now)["rounds"]==0
`));

test("Auto activity survives the raw storage limit without double counting repeated compaction", () => check(String.raw`
now=datetime.now(timezone.utc)
def small(i):
    stamp=(now-timedelta(minutes=i)).isoformat().replace("+00:00","Z")
    return {"id":str(i),"source":"maxspeed","network":{"key":"wifi","label":"Wi-Fi"},
            "startedAt":stamp,"finishedAt":stamp,"results":[],"speedTransferBytes":100}
history={"runs":[small(i) for i in (1,2,3,4,1500)],"daily":{}}
DIAGNOSTICS_HISTORY_LIMIT=2
expected=auto_day_activity(history,"wifi",now.timestamp())
assert expected["bytes"]==400
compact_diagnostics(history)
assert len(history["runs"])==2
assert auto_day_activity(history,"wifi",now.timestamp())==expected
compact_diagnostics(history)
assert auto_day_activity(history,"wifi",now.timestamp())==expected
assert auto_day_activity(history,"wifi",(now+timedelta(minutes=1437,seconds=1)).timestamp())["rounds"]==2
`));


test("scheduled Auto rounds replace persisted manual status before probes and preserve the last completed check", () => check(String.raw`
with tempfile.TemporaryDirectory() as directory:
    previous_app = APP_DIR
    APP_DIR = Path(directory)
    # Keep every persisted client fixture inside this temporary installation.
    for name, value in list(globals().items()):
        if isinstance(value, Path) and name not in ("APP_DIR", "previous_app"):
            try:
                relative = value.relative_to(previous_app)
            except ValueError:
                continue
            globals()[name] = APP_DIR / relative
    config = {"outbounds":[{"tag":"a","protocol":"vless","settings":{"address":"fixture.invalid"}}],
              "routing":{"balancers":[{"tag":"g","selector":["a"],"fallbackTag":"a"}],
                         "rules":[{"type":"field","balancerTag":"g","domain":["example.org"]}]}}
    CONFIG_PATH.write_text(json.dumps(config))
    config_data = lambda: config
    network_context = lambda: {"key":"fixture","path":"wifi","label":"Fixture"}
    auto_heal_settings = lambda: {"enabled":True,"intervalSeconds":300,"speedLimitMiBPerHour":0}
    is_running = lambda: True
    group_quality_preferences = lambda group: None
    routing_targets = lambda group: ("a","a")
    report_auto_samples = lambda *args: None
    last_completed = "2026-11-26T08:00:00Z"
    warning = {"at":last_completed,"detail":"Previous route restoration was not confirmed"}
    for outcome, rollback in ((status, kind) for kind in (None, "saved", "flag") for status in ("healthy", "error")):
        ENDPOINT_AUTO = EndpointAuto()
        ENDPOINT_AUTO.observe_ping_speeds = lambda *args: None
        ENDPOINT_STATE.write_text("auto")
        if rollback == "flag":
            ENDPOINT_AUTO.generation = auto_generation()
            ENDPOINT_AUTO.rollback_failed = True
        AUTO_HEAL_STATE_PATH.write_text(json.dumps({
            "status":"manual","lastCheck":last_completed,"detail":None,"healing":False,
            "lastRollbackError":warning if rollback == "saved" else None
        }))
        restore_auto_heal_state()
        observed = []
        def ensure(config, network):
            payload = auto_heal_payload()
            persisted = json.loads(AUTO_HEAL_STATE_PATH.read_text())
            observed.append(payload["state"])
            expected = "error" if rollback else "checking"
            assert payload["state"]["status"] == persisted["status"] == expected, payload
            assert payload["state"]["healing"] and persisted["healing"]
            if rollback:
                assert payload["state"]["lastRollbackError"] and persisted["lastRollbackError"]
                if rollback == "saved":
                    assert payload["state"]["lastRollbackError"] == warning
            assert payload["state"]["lastCheck"] == persisted["lastCheck"] == last_completed
            if outcome == "error":
                raise RuntimeError("fixture probe startup failure")
            ENDPOINT_AUTO.probes.ports = {"a":1}
        ENDPOINT_AUTO.probes.ensure = ensure
        ENDPOINT_AUTO.measure = lambda groups, samples: samples.append({
            "group":"g","endpoint":"a","reachable":True,"latencyMs":100,
            "speedMbps":None,"checkedAt":utc_now()
        })
        result = auto_heal_check()
        assert len(observed) == 1
        state = result["state"]
        assert state["status"] == outcome and not state["healing"], result
        assert json.loads(AUTO_HEAL_STATE_PATH.read_text())["status"] == outcome
        assert not DIAGNOSTICS_STATE["running"]
        if outcome == "healthy":
            assert state["lastCheck"] != last_completed and state["lastRollbackError"] is None
        else:
            assert state["lastCheck"] == last_completed
            assert bool(state["lastRollbackError"]) == bool(rollback)
    # A forced check still respects the explicit endpoint pin.
    observed.clear()
    ENDPOINT_STATE.write_text("a")
    result = auto_heal_check(True)
    assert result["state"]["status"] == "manual" and not result["state"]["healing"]
    assert result["state"]["lastCheck"] == last_completed and not observed
`));
