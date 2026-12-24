import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import net from "node:net";
import { randomInt } from "node:crypto";
import pg from "pg";
import Fastify from "fastify";
import cookie from "@fastify/cookie";
import { runMigrations } from "../src/migrations.js";
import { registerBezSupportRoutes, supportDeviceId, getBezDeviceReports } from "../src/bez-support.js";

const bin = process.env.BEZ_TEST_POSTGRES_BIN || "/usr/lib/postgresql/18/bin";
const available = process.platform !== "win32" && existsSync(join(bin,"initdb")) && existsSync(join(bin,"postgres"));
const installation="1b042a42-69d9-49cb-8319-d78409d36e01";
const state={platform:"windows",version:"1.3.0",running:true,profile:"smart",connection:"global"};

async function unusedPort() {
  for (let attempt=0;attempt<40;attempt++) {
    const server=net.createServer();
    const port=randomInt(18101,65000);
    try {
      server.listen(port,"127.0.0.1");
      await once(server,"listening");
      await new Promise<void>((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
      return port;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") throw error;
    }
  }
  throw new Error("No isolated PostgreSQL port available");
}
async function stop(child:ChildProcess) {
  if(child.exitCode!==null)return;
  const ended=once(child,"exit");
  child.kill("SIGTERM");
  const timeout=setTimeout(()=>child.kill("SIGKILL"),5000);timeout.unref();
  try {await ended} finally {clearTimeout(timeout)}
}

test("support HTTP lifecycle uses isolated PostgreSQL: consent, authorization, one claim, receipts, revoke and expiry",{skip:!available,timeout:45000},async()=>{
  // Never consumes DATABASE_URL or connects to the shared cluster.
  const root=join(process.cwd(),".tmp");mkdirSync(root,{recursive:true});
  const directory=mkdtempSync(join(root,"support-pg-"));
  let server:ChildProcess|undefined, pool:pg.Pool|undefined;
  const app=Fastify();
  try {
    const data=join(directory,"data");
    const init=spawnSync(join(bin,"initdb"),["-D",data,"-U","bez_fixture","-A","trust","--no-locale","--encoding=UTF8"],{encoding:"utf8",timeout:15000});
    assert.equal(init.status,0,init.stderr);
    const port=await unusedPort();
    server=spawn(join(bin,"postgres"),["-D",data,"-h","127.0.0.1","-p",String(port),"-c","unix_socket_directories=","-c","max_connections=8","-c","shared_buffers=16MB","-c","fsync=off"],{stdio:["ignore","ignore","pipe"]});
    let log="";
    server.stderr!.on("data",value=>{log=(log+String(value)).slice(-8000)});
    pool=new pg.Pool({host:"127.0.0.1",port,user:"bez_fixture",database:"postgres",max:3,connectionTimeoutMillis:500});
    let ready=false;
    for(let i=0;i<80;i++){
      try {await pool.query("select 1");ready=true;break} catch {if(server.exitCode!==null)break;await new Promise(resolve=>setTimeout(resolve,50))}
    }
    assert.ok(ready,log);
    await runMigrations(pool);
    await pool.query(`
      insert into accounts(id,login,display_name,password_hash,role) values
        (101,'fixture-admin','Fixture Admin','unused','admin'),
        (102,'fixture-user','Fixture User','unused','user'),
        (103,'fixture-other','Fixture Other','unused','user');
      insert into vpn_clients(id,account_id,xray_uuid) values
        (201,102,'d08d03ee-a9d4-44d5-929f-9e9223379174'),
        (202,103,'b789bdf8-11cd-4abe-92c5-99ad971a7a60');
      insert into subscription_tokens(client_id,token) values (201,'fixture-client-token'),(202,'fixture-other-token');
      insert into sessions(id,account_id,expires_at) values ('fixture-admin-session',101,now()+interval '1 hour'),('fixture-user-session',102,now()+interval '1 hour');
    `);
    await app.register(cookie);
    registerBezSupportRoutes(app,{pool,baseUrl:"https://vpn.example.test"});
    const key="a".repeat(64),device=supportDeviceId(key);
    const until=new Date(Date.now()+600_000).toISOString();
    const body={deviceKey:key,installation,consentUntil:until,state};
    const poll=(payload:object=body,token="fixture-client-token")=>app.inject({method:"POST",url:"/api/user/bez-support/poll",headers:{authorization:"Bearer "+token},payload});
    const admin=(action="check",session="fixture-admin-session",which=device)=>app.inject({method:"POST",url:"/api/admin/users/102/bez-support/"+which,headers:{origin:"https://vpn.example.test",cookie:"vpn_panel_sid="+session},payload:{action}});
    assert.equal((await poll(body,"wrong-token")).statusCode,401);
    assert.equal((await poll({...body,state:{...state,token:"secret"}})).statusCode,400);
    assert.equal((await poll({...body,consentUntil:new Date(Date.now()+7_200_000).toISOString()})).statusCode,403);
    const first=await poll();assert.equal(first.statusCode,200,first.body);assert.equal(first.json().request,null);
    const stored=(await pool.query("select *,lease_until<=consent_until and lease_until<=now()+interval '91 seconds' as bounded from bez_support_devices")).rows[0];
    assert.equal(stored.device_id,device);assert.equal(stored.bounded,true);
    assert.ok(!JSON.stringify(stored).includes(key));
    assert.equal((await poll({...body,installation:"c782710b-d09b-4a4a-9f2e-b9e50f3103e1"})).statusCode,403);
    assert.equal((await admin("check","fixture-user-session")).statusCode,403);
    assert.equal((await admin("shell")).statusCode,400);
    assert.equal((await admin("connection-vpn")).statusCode,409);
    assert.equal((await admin()).statusCode,302);
    assert.equal((await admin()).statusCode,409);
    const responses=await Promise.all([poll(),poll()]);
    for(const response of responses)assert.equal(response.statusCode,200,response.body);
    const offers=responses.map(response=>response.json().request).filter(Boolean);
    assert.equal(offers.length,1,"concurrent polls must claim once");
    const offer=offers[0];
    assert.equal(offer.action,"check");assert.ok(Date.parse(offer.expiresAt)<=Date.now()+121_000);
    const requestRow=(await pool.query("select admin_id::text from bez_support_requests where id=$1",[offer.id])).rows[0];
    assert.equal(requestRow.admin_id,"101");
    const wrongDevice={...body,deviceKey:"b".repeat(64),receipt:{id:offer.id,result:"failed"}};
    assert.equal((await poll(wrongDevice)).statusCode,200);
    assert.equal((await pool.query("select result from bez_support_requests where id=$1",[offer.id])).rows[0].result,null);
    assert.equal((await poll({...body,receipt:{id:offer.id,result:"failed"}},"fixture-other-token")).statusCode,200);
    assert.equal((await pool.query("select result from bez_support_requests where id=$1",[offer.id])).rows[0].result,null);
    assert.equal((await poll({...body,receipt:{id:offer.id,result:"applied"}})).statusCode,200);
    await poll({...body,receipt:{id:offer.id,result:"failed"}});
    assert.equal((await pool.query("select result from bez_support_requests where id=$1",[offer.id])).rows[0].result,"applied");
    // A client cannot extend the original session by polling with a later date.
    await poll({...body,consentUntil:new Date(Date.now()+1_800_000).toISOString()});
    assert.equal(new Date((await pool.query("select consent_until from bez_support_devices where account_id=102 and device_id=$1",[device])).rows[0].consent_until).toISOString(),until);
    assert.equal((await admin("profile-full")).statusCode,302);
    const revoke=await app.inject({method:"POST",url:"/api/user/bez-support/revoke",headers:{authorization:"Bearer fixture-client-token"},payload:{deviceKey:key,installation}});
    assert.equal(revoke.statusCode,202);
    assert.equal((await poll()).statusCode,403);
    assert.equal((await admin()).statusCode,409);
    const pending=(await pool.query("select result from bez_support_requests where account_id=102 and device_id=$1 and claimed_at is null",[device])).rows[0];
    assert.equal(pending.result,"declined","revocation must close queued actions immediately");
    const reports=await getBezDeviceReports(pool,"102");
    assert.equal(reports.support.find(row=>row.device_id===device)?.available,false);
    const freshKey="c".repeat(64),fresh=supportDeviceId(freshKey),freshBody={...body,deviceKey:freshKey};
    await poll(freshBody);
    assert.equal((await admin("check","fixture-admin-session",fresh)).statusCode,302);
    await pool.query("update bez_support_requests set expires_at=now()-interval '1 second' where device_id=$1",[fresh]);
    assert.equal((await poll(freshBody)).json().request,null,"expired queued action must not run");
    await pool.query("update bez_support_devices set lease_until=now()-interval '1 second' where device_id=$1",[fresh]);
    assert.equal((await admin("check","fixture-admin-session",fresh)).statusCode,409);
    const status=await app.inject({method:"POST",url:"/api/user/bez-device-status",headers:{authorization:"Bearer fixture-client-token"},payload:{installation,state}});
    assert.equal(status.statusCode,202);
    assert.equal((await getBezDeviceReports(pool,"102")).devices.length,1);
    // A panel installed before the Auto mode accepts its action after an upgrade.
    await pool.query("alter table bez_support_requests drop constraint bez_support_requests_action_check, add constraint bez_support_requests_action_check check (action in ('check','repair','update','connection-http','connection-socks','connection-smart-dns','connection-vpn','profile-smart','profile-full','auto-speed','auto-ping'))");
    await runMigrations(pool);
    const macKey="d".repeat(64),mac=supportDeviceId(macKey);
    await poll({...body,deviceKey:macKey,state:{...state,platform:"macos"}});
    assert.equal((await admin("auto-balanced","fixture-admin-session",mac)).statusCode,302);
    await pool.query("update accounts set enabled=false where id=102");
    assert.equal((await poll(freshBody)).statusCode,401);
    assert.equal((await admin("check","fixture-admin-session",fresh)).statusCode,409);
  } finally {
    await app.close();
    if(pool)await pool.end();
    if(server)await stop(server);
    rmSync(directory,{recursive:true,force:true});
  }
});
