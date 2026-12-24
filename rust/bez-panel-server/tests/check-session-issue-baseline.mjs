import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const dep = createRequire(new URL("../../../package.json", import.meta.url));
const Fastify = dep("fastify"), cookie = dep("@fastify/cookie"), { z } = dep("zod");
const auth = readFileSync(new URL("../../../src/auth.ts", import.meta.url), "utf8");
const server = readFileSync(new URL("../../../src/server.ts", import.meta.url), "utf8");

const COOKIE_NAME = auth.match(/^const COOKIE_NAME = "([^"]+)";$/m)?.[1];
const SESSION_DAYS = Number(auth.match(/^const SESSION_DAYS = (\d+);$/m)?.[1]);
assert.equal(COOKIE_NAME, "vpn_panel_sid");
assert.equal(SESSION_DAYS, 30);

function body(name,next) {
  const marker = new RegExp("^export (?:async )?function " + name + "\\(", "m");
  const a = auth.search(marker);
  assert.ok(a >= 0);
  const rest = auth.slice(a);
  const b = next ? rest.search(new RegExp("^export (?:async )?function " + next + "\\(", "m")) : rest.length;
  assert.ok(b > 0);
  const block = rest.slice(0,b);
  return block.slice(block.indexOf(" {")+2,block.lastIndexOf("}")).replace("pool.query<Account>(", "pool.query(");
}

const events = [];
const dummy = Symbol("fixture dummy verification path");
const activeHash = Symbol("fixture trusted verifier target");
const verifyPassword = async (supplied,target) => {
  events.push(target===dummy?"verify-dummy":"verify");
  return target===activeHash && supplied==="fixture-correct";
};
const credentials = new Function("verifyPassword","DUMMY_PASSWORD_HASH","return async function(pool,login,password,role) {"+body("accountForCredentials","accountForLogin")+"}")(verifyPassword,dummy);
const token = "fixture-session-id";
const randomToken = bytes => { assert.equal(bytes,36); events.push("generate"); return token; };
const loginAccount = new Function("accountForCredentials","randomToken","SESSION_DAYS","return async function(pool,login,password,role) {"+body("loginAccount","accountFromRequest")+"}")(credentials,randomToken,SESSION_DAYS);
const setSessionCookie = new Function("COOKIE_NAME","SESSION_DAYS","return function(reply,sessionId) {"+body("setSessionCookie",null)+"}")(COOKIE_NAME,SESSION_DAYS);

let fixture;
const pool = {async query(sql,args) {
  if(sql.startsWith("select")) {
    assert.match(sql,/from accounts where login = \$1 and role = \$2/);
    assert.deepEqual(args,[fixture.login,fixture.required]);
    events.push("lookup");
    if(fixture.lookupFailure) throw new Error("fixture lookup unavailable");
    return {rows: fixture.accountRole===fixture.required ? [{id:"fixture-account",role:fixture.accountRole,enabled:!fixture.disabled,password_hash:activeHash}] : []};
  }
  assert.match(sql,/insert into sessions \(id, account_id, expires_at\)\s*values \(\$1, \$2, now\(\) \+ interval '30 days'\)/);
  assert.deepEqual(args,[token,"fixture-account"]);
  events.push("insert");
  if(fixture.insertFailure) throw new Error("fixture insert unavailable");
  return {};
}};
const loginPage = (kind,error) => "<p>fixture "+kind+" "+error+"</p>";
const app=Fastify(); await app.register(cookie);
for(const role of ["user","admin"]) {
  const start = "  app.post(\"/api/"+role+"/login\", async (request, reply) => {\n";
  const a=server.indexOf(start),b=server.indexOf("\n  });",a);
  assert.ok(a>=0 && b>a);
  new Function("app","z","loginAccount","pool","loginPage","setSessionCookie",
    server.slice(a,b+"\n  });".length))(app,z,loginAccount,pool,loginPage,setSessionCookie);
}
const cases = [
 {id:"user",required:"user",accountRole:"user",status:302,location:"/account"},
 {id:"admin",required:"admin",accountRole:"admin",status:302,location:"/admin"},
 {id:"unknown",required:"user",status:401,expected:["lookup","verify-dummy"]},
 {id:"disabled",required:"user",accountRole:"user",disabled:true,status:401,expected:["lookup","verify-dummy"]},
 {id:"role mismatch",required:"admin",accountRole:"user",status:401,expected:["lookup","verify-dummy"]},
 {id:"bad password",required:"user",accountRole:"user",password:"fixture-wrong",status:401,expected:["lookup","verify"]},
 {id:"lookup failure",required:"user",accountRole:"user",lookupFailure:true,status:500,expected:["lookup"]},
 {id:"insert failure",required:"user",accountRole:"user",insertFailure:true,status:500},
];
try {
  for(const entry of cases) {
    fixture={login:"fixture-login",...entry};
    const r=await app.inject({method:"POST",url:"/api/"+entry.required+"/login",payload:{login:fixture.login,password:entry.password??"fixture-correct"}});
    assert.equal(r.statusCode,entry.status,entry.id);
    assert.deepEqual(events.splice(0),entry.expected??["lookup","verify","generate","insert"],entry.id);
    if(entry.status===302) {
      assert.equal(r.headers.location,entry.location);
      const parts=r.headers["set-cookie"].split("; ");
      assert.equal(parts[0],COOKIE_NAME+"="+token);
      assert.deepEqual(parts.slice(1).sort(),["HttpOnly","Max-Age=2592000","Path=/","SameSite=Strict","Secure"].sort());
      assert.equal(r.body,"");
    } else {
      assert.equal(r.headers["set-cookie"],undefined);
      assert.equal(r.headers.location,undefined);
      if(entry.status===401) {
        assert.match(r.headers["content-type"],/^text\/html/);
        assert.equal(r.body,loginPage(entry.required,"bad credentials"));
      }
    }
    console.log("PASS issue",entry.id);
  }
} finally { await app.close(); }
