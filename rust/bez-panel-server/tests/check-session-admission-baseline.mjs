import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const dep = createRequire(new URL("../../../package.json", import.meta.url));
const Fastify = dep("fastify"), cookie = dep("@fastify/cookie");
const source = readFileSync(new URL("../../../src/auth.ts", import.meta.url), "utf8");
const pick = (name,next) => {
 const a=source.indexOf("export async function "+name+"("), b=source.indexOf("export async function "+next+"(");
 assert.ok(a>=0 && b>a);
 const s=source.slice(a,b);
 // The guard body is otherwise JavaScript; remove one TypeScript-only generic.
 return s.slice(s.indexOf(" {")+2,s.lastIndexOf("}")).replace("pool.query<Account>(", "pool.query(");
};
const from = new Function("COOKIE_NAME","return async function(pool,request) {"+pick("accountFromRequest","requireRole")+"}")("vpn_panel_sid");
const guard = new Function("accountFromRequest","return async function(pool,request,reply,role) {"+pick("requireRole","logout")+"}")(from);
const app=Fastify(); await app.register(cookie);
const cases=[
 ["missing", "user", undefined, undefined, 401, undefined, 0],
 ["empty", "user", "", "", 401, undefined, 0],
 ["expired", "user", "expired", "text/html", 302, "/login", 1],
 ["disabled", "admin", "disabled", "text/html", 302, "/admin", 1],
 ["not admin", "admin", "user", undefined, 401, undefined, 1],
 ["admin not user", "user", "admin", "application/json", 401, undefined, 1],
 ["legacy substring", "admin", "none", "application/json,text/html;q=0", 302, "/admin", 1],
 ["legacy case-sensitive", "admin", "none", "Text/HTML", 401, undefined, 1],
 ["admin admitted", "admin", "admin", "text/html", 200, undefined, 1],
 ["user admitted", "user", "user", undefined, 200, undefined, 1],
];
for (const required of ["admin","user"]) app.get("/"+required,async(req,reply)=>{
 const account=await guard({query:mock},req,reply,required);
 return account ? reply.send("fixture accepted") : reply;
});
let seen=0;
async function mock(sql,[sessionId]) {
 seen++; assert.match(sql,/s\.id = \$1 and s\.expires_at > now\(\) and a\.enabled = true/);
 return {rows:["admin","user"].includes(sessionId)?[{id:"fixture",role:sessionId,enabled:true}]:[]};
}
try {
 for(const [name,role,sid,accept,status,location,count] of cases){
  seen=0;
  let headers={}; if(sid!==undefined) headers.cookie="vpn_panel_sid="+sid; if(accept!==undefined) headers.accept=accept;
  const r=await app.inject({method:"GET",url:"/"+role,headers});
  assert.equal(r.statusCode,status,name); assert.equal(r.headers.location,location,name); assert.equal(seen,count,name);
  if(status===401) {
   assert.equal(r.body,'{"error":"unauthorized"}',name);
   assert.equal(r.headers["content-type"],"application/json; charset=utf-8",name);
  }
  if(status===302) assert.equal(r.body,"",name);
  console.log("PASS",name);
 }
}finally{await app.close();}
