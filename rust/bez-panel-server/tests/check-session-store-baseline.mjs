import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const dep = createRequire(new URL("../../../package.json", import.meta.url));
const Fastify = dep("fastify"), cookie = dep("@fastify/cookie");

const src = readFileSync(new URL("../../../src/auth.ts", import.meta.url), "utf8");
const cookieName = src.match(/^const COOKIE_NAME = "([^"]+)";$/m)?.[1];
assert.equal(cookieName, "vpn_panel_sid");
function handler(start, next, argumentsText) {
  const a = src.indexOf("export async function " + start + "(");
  const b = src.indexOf("export " + next, a + 1);
  assert.ok(a >= 0 && b > a, start);
  const block = src.slice(a, b);
  const body = block.slice(block.indexOf(" {") + 2, block.lastIndexOf("}")).replace("pool.query<Account>(", "pool.query(");
  return new Function("COOKIE_NAME", "return async function(" + argumentsText + ") {" + body + "}")(cookieName);
}
const lookup = handler("accountFromRequest", "async function requireRole", "pool,request");
const logout = handler("logout", "function setSessionCookie", "pool,request,reply");
const events = [];
const pool = {async query(sql, args) {
  assert.equal(args.length, 1);
  const [id] = args;
  if (sql.startsWith("select")) {
    assert.match(sql, /join accounts a on a\.id = s\.account_id/);
    assert.match(sql, /where s\.id = \$1 and s\.expires_at > now\(\) and a\.enabled = true/);
    events.push("lookup:" + id);
  } else {
    assert.equal(sql, "delete from sessions where id = $1");
    events.push("revoke:" + id);
  }
  if (id === "synthetic-store-error") throw new Error("synthetic store unavailable");
  return { rows: id === "synthetic-active" && sql.startsWith("select") ? [{role:"user", id:"fixture-account"}] : [] };
}};
const app = Fastify();
await app.register(cookie);
app.get("/lookup", async request => {
  const principal = await lookup(pool, request);
  return principal ? "fixture active" : "fixture absent";
});
app.post("/logout", async (request, reply) => {
  await logout(pool, request, reply);
  return reply.redirect("/login");
});
try {
  for (const [id,status,body,wantsLookup] of [
    [null,200,"fixture absent",false], ["",200,"fixture absent",false],
    ["synthetic-active",200,"fixture active",true],
    ["synthetic-unknown",200,"fixture absent",true], ["synthetic-disabled",200,"fixture absent",true],
    ["synthetic-expired",200,"fixture absent",true], ["synthetic-store-error",500,null,true],
  ]) {
    const headers = id === null ? {} : {cookie:cookieName+"="+id};
    const r = await app.inject({method:"GET",url:"/lookup",headers});
    assert.equal(r.statusCode,status);
    if(body!==null) assert.equal(r.body,body);
    assert.deepEqual(events.splice(0), wantsLookup ? ["lookup:" + id] : []);
    console.log("PASS lookup",id===null?"missing":id||"empty");
  }
  for (const [id,status,wantsRevoke] of [
    [null,302,false], ["",302,false], ["synthetic-active",302,true],
    ["synthetic-unknown",302,true], ["synthetic-store-error",500,true],
  ]) {
    const headers = id === null ? {} : {cookie:cookieName+"="+id};
    const r = await app.inject({method:"POST",url:"/logout",headers});
    assert.equal(r.statusCode,status);
    if(status===302) {
      assert.equal(r.headers.location,"/login");
      assert.match(r.headers["set-cookie"],/^vpn_panel_sid=;/);
      assert.match(r.headers["set-cookie"],/; Path=\//);
    } else {
      assert.equal(r.headers["set-cookie"],undefined);
      assert.equal(r.headers.location,undefined);
    }
    assert.deepEqual(events.splice(0), wantsRevoke ? ["revoke:"+id] : []);
    console.log("PASS revoke",id===null?"missing":id||"empty");
  }
} finally {
  await app.close();
}
