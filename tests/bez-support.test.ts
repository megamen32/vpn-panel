import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import Fastify from "fastify";
import { macosBezWebUiPython } from "../src/macos-installer.js";
import { BEZ_SUPPORT, supportActionsFor } from "../src/bez-support-contract.js";
import { deviceStateSchema, supportPollSchema, supportDeviceId, registerBezSupportRoutes, bezDeviceReportsCard, deviceSummary, olderVersion } from "../src/bez-support.js";
import type { DbPool } from "../src/db.js";

test("support shares only the bounded product vocabulary and minimized status",()=>{
  assert.ok(supportActionsFor("macos").includes("repair"));
  assert.ok(supportActionsFor("windows").includes("repair"));
  assert.ok(!supportActionsFor("windows").includes("connection-vpn"));
  assert.ok(!Object.keys(BEZ_SUPPORT).some(k=>/^(shell|exec|script|upgrade|hosts|file)(-|$)/.test(k)));
  const state={platform:"macos",version:"1.2.3",running:true,profile:"smart",connection:"http",strategy:"maxspeed"};
  assert.ok(deviceStateSchema.safeParse(state).success);
  assert.ok(!deviceStateSchema.safeParse({...state,token:"sensitive"}).success);
  assert.ok(!deviceStateSchema.safeParse({...state,history:["example.com"]}).success);
  const key="a".repeat(64);
  assert.notEqual(supportDeviceId(key),key);
  assert.ok(supportPollSchema.safeParse({deviceKey:key,installation:"1b042a42-69d9-49cb-8319-d78409d36e01",consentUntil:new Date().toISOString(),state}).success);
});

test("anonymous clients and cross-origin admin requests cannot create support actions",async()=>{
  const app=Fastify();
  const pool={query(){throw new Error("unauthenticated request touched database");}} as unknown as DbPool;
  registerBezSupportRoutes(app,{pool,baseUrl:"https://vpn.example.test"});
  try {
    const state={platform:"macos",version:"1.2.3",running:true,profile:"smart",connection:"http"};
    const p={installation:"1b042a42-69d9-49cb-8319-d78409d36e01",state};
    assert.equal((await app.inject({method:"POST",url:"/api/user/bez-device-status",payload:p})).statusCode,401);
    assert.equal((await app.inject({method:"POST",url:"/api/user/bez-support/poll",payload:{...p,deviceKey:"a".repeat(64),consentUntil:new Date(Date.now()+60000).toISOString()}})).statusCode,401);
    assert.equal((await app.inject({method:"POST",url:"/api/admin/users/1/bez-support/"+"a".repeat(64),headers:{origin:"https://other.example.test"},payload:{action:"check"}})).statusCode,403);
  } finally {await app.close();}
});

test("Mac support requires local consent, ignores unknown or stale offers, revokes, and respects telemetry off",()=>{
  const fixture=String.raw`
APP_DIR=Path(tempfile.mkdtemp())
AUTO_INSTALLATION=APP_DIR/"installation"
TELEMETRY_PATH=APP_DIR/"telemetry"
calls=[]
state={"running":True,"profile":"smart","connection":"socks","endpoint":{"mode":"auto","strategy":"maxspeed","active":{"bez-ai-us":"test-route"}}}
status_payload=lambda:state
desktop_action=lambda payload:(calls.append(("action",payload)) or (200,{}))
quick_setup=lambda request_id:{"outcome":"healthy"}
def post(path,payload):
    calls.append((path,payload))
    return {"request":None}
support_post=post
assert not support_settings_payload()["supportEnabled"]
assert not support_settings_payload()["telemetryEnabled"]
support_settings_set({"telemetryEnabled":False})
assert not telemetry_enabled()
support_tick(True)
assert not calls
support_settings_set({"supportEnabled":True})
session=SUPPORT_SESSION
assert support_settings_payload()["supportEnabled"]
assert "key" not in support_settings_payload()
assert not telemetry_enabled()
support_tick(True)
assert [x[0] for x in calls]==["/api/user/bez-support/poll"]
assert calls[-1][1]["state"]["activeRoutes"]==[{"group":"bez-ai-us","endpoint":"test-route"}]
offer={"id":str(uuid.uuid4()),"action":"connection-http","expiresAt":datetime.fromtimestamp(time.time()+60,timezone.utc).isoformat()}
support_accept(session,offer)
assert calls[-1]==("action",{"action":"connection","value":"global","transport":"http"})
count=len(calls)
support_accept(session,offer)
support_accept(session,{**offer,"id":str(uuid.uuid4()),"action":"shell"})
support_accept(session,{**offer,"id":str(uuid.uuid4()),"expiresAt":"2020-01-01T00:00:00Z"})
assert len(calls)==count
support_tick(False)
assert calls[-1][1]["receipt"]["result"]=="applied"
support_settings_set({"supportEnabled":False})
assert not support_settings_payload()["supportEnabled"]
count=len(calls)
support_accept(session,{**offer,"id":str(uuid.uuid4())})
support_tick(True)
assert len(calls)==count
support_settings_set({"telemetryEnabled":True})
support_tick(True)
assert calls[-1][0]=="/api/user/bez-device-status"
support_settings_set({"supportEnabled":True})
session=SUPPORT_SESSION
session["deadline"]=time.monotonic()-1
assert not support_settings_payload()["supportEnabled"]
count=len(calls)
support_accept(session,{**offer,"id":str(uuid.uuid4())})
assert len(calls)==count
`;
  const result=spawnSync("python3",["-c",'import sys; g={"__name__":"bez_test"}; exec(sys.stdin.read(),g)'],{
    input:macosBezWebUiPython(JSON.stringify("https://vpn.example.test"),JSON.stringify("test-token"))+"\n"+fixture,
    encoding:"utf8",timeout:10000
  });
  assert.equal(result.status,0,result.stderr||result.stdout);
});

test("admin device reports localize every state and support action without changing Russian defaults",()=>{
  const when="2026-11-26T00:00:00.000Z",installation="1b042a42-69d9-49cb-8319-d78409d36e01";
  const state={platform:"macos",version:"1.3.0",running:true,profile:"smart",connection:"http",strategy:"maxspeed",activeRoutes:[{group:"us",endpoint:"test-route"}],diagnostics:{status:"healthy",lastCheck:when}};
  const data={
    devices:[{installation,state,last_seen:when,online:true},{installation,state:{...state,running:false},last_seen:when,online:false}],
    reports:[{installation,checked_at:when,strategy:"maxspeed",samples:[{group:"us",endpoint:"test-route",latencyMs:10,speedMbps:25,reachable:true},{group:"de",endpoint:"other-route",reachable:false}]}],
    support:[
      {installation,device_state:state,device_id:"a".repeat(64),available:true,consent_until:when,last_request:{action:"check",expired:true}},
      {installation,device_state:state,available:false,last_request:{action:"repair",claimed:true}},
      {installation,device_state:state,available:false,last_request:{action:"update"}},
    ],
  };
  const admin=bezDeviceReportsCard("1",data,"en"),russian=bezDeviceReportsCard("1",data);
  assert.doesNotMatch(admin,/[а-яА-ЯёЁ]/);
  assert.match(admin,/BezVPN diagnostics and support/);
  assert.match(admin,/Xray running/);assert.match(admin,/Xray stopped/);
  assert.match(admin,/Recent heartbeat/);assert.match(admin,/No recent data/);
  assert.match(admin,/10\.0 ms/);assert.match(admin,/25\.0 Mbps/);assert.match(admin,/not measured/);
  assert.match(admin,/expired, result unknown/);assert.match(admin,/accepted by client/);assert.match(admin,/pending/);
  assert.match(admin,/>Check routes<\/option>/);assert.match(admin,/>Set up automatically<\/option>/);
  for(const action of supportActionsFor("macos"))assert.ok(admin.includes('<option value="'+action+'">'),action);
  assert.match(russian,/Диагностика и помощь BezVPN/);assert.match(russian,/Проверить маршруты/);assert.match(russian,/Сделать хорошо/);
  const empty=bezDeviceReportsCard("1",{devices:[],reports:[],support:[]},"en");
  assert.doesNotMatch(empty,/[а-яА-ЯёЁ]/);assert.match(empty,/No recent device status/);assert.match(empty,/No active support sessions/);
});

// Protects: the panel must accept the last failure only as a code, and show a
// person which system, version and failure a device has.
test("a device names its last failure by code only and the panel explains it in words",()=>{
  const state={platform:"windows" as const,arch:"arm64" as const,version:"1.4.0",running:true,profile:"smart" as const,connection:"global" as const,
    lastError:{code:"no-exit" as const,mode:"global" as const,at:"2026-12-24T14:20:00.000Z"}};
  assert.ok(deviceStateSchema.safeParse(state).success);
  assert.ok(deviceStateSchema.safeParse({...state,platform:"linux"}).success);
  assert.ok(!deviceStateSchema.safeParse({...state,lastError:{...state.lastError,code:"example.com"}}).success);
  assert.ok(!deviceStateSchema.safeParse({...state,lastError:{...state.lastError,message:"free text"}}).success);
  const shown=deviceSummary(state,new Date("2026-12-24T14:25:00.000Z"),"ru","1.4.4");
  assert.equal(shown.system,"Windows ARM64");
  assert.equal(shown.version,"Версия 1.4.0 (отстаёт, вышла 1.4.4)");
  assert.match(shown.seen,/^Последняя связь: 24\.12\.2026, 17:25 МСК$/);
  assert.match(shown.error,/^Последняя ошибка: серверы VPN не отвечали, режим global, 24\.12\.2026, 17:20 МСК$/);
  const {lastError:_,...healthy}=state;
  assert.equal(deviceSummary({...healthy,version:"1.4.4"},new Date(0),"ru","1.4.4").version,"Версия 1.4.4");
  assert.equal(deviceSummary(healthy,new Date(0),"ru","1.4.4").error,"Ошибок не было");
  const {arch:__,...older}=healthy;
  assert.equal(deviceSummary(older,new Date(0),"ru","1.4.4").error,"Об ошибках эта версия не сообщает");
});

test("only a lower version counts as outdated",()=>{
  assert.ok(olderVersion("1.4.4","1.5.0"));assert.ok(olderVersion("1.4","1.4.1"));assert.ok(olderVersion("1.9.0","1.10.0"));
  assert.ok(!olderVersion("1.5.0","1.4.4"));assert.ok(!olderVersion("1.4.0","1.4"));
});
