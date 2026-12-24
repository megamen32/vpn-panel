import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = file => readFileSync(new URL(file,import.meta.url),"utf8");
const repo=read("../../../src/repository.ts");
const rust=read("../src/account_pg_port.rs");
const a=repo.indexOf("export async function updateUser("), b=repo.indexOf("export async function deleteUser(",a);
assert.ok(a>=0&&b>a);
const block=repo.slice(a,b);
const start=block.indexOf("): Promise<void> {");
assert.ok(start>=0);
const body=block.slice(start+"): Promise<void> {".length,block.lastIndexOf("}")).replace("client.query<{ id: string }>(", "client.query(");
const hash=async()=>{ throw new Error("no password in this fixture"); };
const updateUser=new Function("hashPassword","return async function(pool,accountId,input) {"+body+"}")(hash);
const account="fixture-account", clientId="fixture-client", selected=["fixture-a","fixture-z"];
const norm=sql=>sql.trim().replace(/\s+/g," ").replace(/\(\s+/g,"(").replace(/\s+\)/g,")");
function getSql(label){
  const r=rust.match(new RegExp("pub const "+label+": &str =\\s*r?#?\"([\\s\\S]*?)\"#?;"));
  assert.ok(r,label); return norm(r[1]);
}
const accountSql=getSql("UPDATE_ACCOUNT"), clientSql=getSql("UPDATE_CLIENT"), deleteSql=getSql("DELETE_UNSELECTED_PRIVATE"),
  addSql=getSql("INSERT_SELECTED"), backfillSql=getSql("BACKFILL_ENABLED");
assert.equal(getSql("LOCK_USER"),"select id::text from accounts where id = $1 and role = 'user' for update");
assert.equal(getSql("LOCK_CLIENT"),"select id::text from vpn_clients where account_id = $1 for update");

for(const [name,ids,hasClient,fail,expectedWrites] of [
  ["normal",selected,true,false,[accountSql,clientSql,deleteSql,addSql,addSql,backfillSql]],
  ["empty",[],true,false,[accountSql,clientSql,deleteSql,backfillSql]],
  ["no client",selected,false,false,[accountSql,clientSql]],
  ["rollback at profile insert",selected,true,true,[accountSql,clientSql,deleteSql,addSql]],
]){
  const writes=[], trace=[];
  const db={async query(raw,args){
    const sql=norm(raw);
    if(["begin","commit","rollback"].includes(sql)){ trace.push(sql); return {}; }
    if(sql.startsWith("select id::text from vpn_clients")){
      assert.deepEqual(args,[account]);trace.push("client-lookup");return {rows:hasClient?[{id:clientId}]:[]};
    }
    writes.push(sql);
    if(sql===accountSql) assert.deepEqual(args,[account,"fixture-login",null,null,false]);
    else if(sql===clientSql) assert.deepEqual(args,[account,false]);
    else if(sql===deleteSql) assert.deepEqual(args,[clientId,ids]);
    else if(sql===addSql){
      assert.deepEqual(args,[clientId,ids[writes.filter(value=>value===addSql).length-1]]);
      if(fail)throw new Error("fixture insert refused");
    }
    else if(sql===backfillSql) assert.deepEqual(args,[clientId]);
    else assert.fail("unexpected SQL");
    return {};
  },release(){trace.push("release");}};
  const run=()=>updateUser({connect:async()=>db},account,{login:"fixture-login",enabled:false,endpointIds:ids});
  if(fail) await assert.rejects(run,/fixture insert refused/); else await run();
  assert.deepEqual(writes,expectedWrites,name);
  assert.deepEqual(trace,["begin","client-lookup",fail?"rollback":"commit","release"],name);
  console.log("PASS account PG baseline",name);
}
