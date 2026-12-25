// Test-only differential baseline. The guarded launcher creates/owns the PostgreSQL instance.
import assert from "node:assert/strict";
import { readFile, realpath, stat } from "node:fs/promises";
import { createRequire, stripTypeScriptTypes } from "node:module";
import { join } from "node:path";
const [lab, socket, port, repo, packagePath] = process.argv.slice(2);
assert.ok((await realpath(socket)).startsWith((await realpath(lab)) + "/"));
assert.ok((await stat(join(socket, ".s.PGSQL." + port))).isSocket());
const require = createRequire(packagePath);
const { Client } = require("pg");
const fastify = require("fastify");
const { z } = require("zod");
const input = JSON.parse(await readFile(new URL("./cases.json", import.meta.url),"utf8"));
const server = await readFile(join(repo, "src/server.ts"),"utf8");
const subscriptions = await readFile(join(repo, "src/subscriptions.ts"),"utf8");
function between(s,a,b) { const i=s.indexOf(a), j=s.indexOf(b,i); assert.ok(i>=0 && j>i); return s.slice(i,j).trim(); }
const producer = stripTypeScriptTypes([
  between(subscriptions,"export async function bundleByToken(","export async function bundleByAccount("),
  between(subscriptions,"export function stringConfig(","/** Fragmentation"),
  between(subscriptions,"export function endpointIconName(","/** A public product"),
  between(subscriptions,"export function orderedSubscriptionEndpoints(","export function v2raySubscription("),
].join("\n")).replaceAll("export async function","async function").replaceAll("export function","function");
const route = between(server,'  app.get("/sub/:token/plain",','  app.get("/sub/:token/v2ray",');
const privacy = between(server,'  app.addHook("onSend",','  // Helper: compare a bearer key');
const errorHandler = between(server, '  app.setErrorHandler(', '  await app.listen(');
const register = new Function("app","z","pool","endpointsForClient","happHeaders","captureHwid","secure","recordFormat","SmartDnsPolicyConflictError",
  producer.replace("function allEndpointLinks", "function legacyAllEndpointLinks") +
  "\nfunction allEndpointLinks(...args) { recordFormat(); return legacyAllEndpointLinks(...args); }\n" +
  privacy + "\n" + route + "\n" + errorHandler);
const expectedUri = "hy2://00000000-0000-4000-8000-000000000001@native.fixture.invalid:7443?sni=native.fixture.invalid&insecure=0#%F0%9F%87%AB%F0%9F%87%AE%20Fixture%20(Hysteria2)\n";
const endpoint = { enabled:true, id:"fi-native", label:"Fixture", kind:"hysteria2", address:"native.fixture.invalid", port:7443, config:{} };
input.push(
  { key:"fixture-metadata-fails", status:500, touched:true, events:["lookup","touch","scope:working","metadata"] },
  { key:"fixture-capture-fails", status:200, body:"\n", touched:true, events:["lookup","touch","scope:working","metadata","capture","format"] },
);
const client = new Client({host:socket, port:Number(port),database:"postgres",user:"fixture_owner",connectionTimeoutMillis:1000,statement_timeout:2000});
await client.connect();
try {
  assert.equal((await client.query("show listen_addresses")).rows[0].listen_addresses, "");
  for (const key of ["fixture-metadata-fails","fixture-capture-fails"]) {
    await client.query("insert into subscription_tokens(token,client_id,enabled) values($1,10,true)",[key]);
  }
  for (const test of input) {
    const trace=[];
    const app = fastify({logger:false});
    try {
      register(app,z,{
        async query(sql,args) {
          assert.deepEqual(args,[test.key]);
          if (sql.startsWith("select")) {
            trace.push("lookup");
            if (test.key !== "fixture-lookup-fails") return client.query(sql,args);
            await client.query("SET ROLE fixture_no_select");
            try { return await client.query(sql,args); }
            finally { await client.query("RESET ROLE"); }
          }
          trace.push("touch");
          return client.query(sql,args);
        }
      },async (_pool,id,scope)=>{
        trace.push("scope:" + scope);
        const used=await client.query("select last_used_at <> '2000-01-01 UTC'::timestamptz as touched from subscription_tokens where token=$1",[test.key]);
        assert.equal(used.rows[0].touched,true,test.key);
        const result=await client.query("select endpoint_scope from fixture_scope where client_id=$1 and endpoint_scope=$2",[id,scope]);
        if (result.rowCount !== 1) throw Error("synthetic scope unavailable");
        return [endpoint];
      },async (reply)=>{trace.push("metadata"); if (test.key==="fixture-metadata-fails") throw Error("synthetic metadata failure"); reply.header("profile-title","BezVPN"); }, async()=>{trace.push("capture");},
      undefined, ()=>{trace.push("format");}, class SmartDnsPolicyConflictError extends Error {});
      const response=await app.inject({method:"GET",url:"/sub/"+test.key+"/plain"});
      assert.equal(response.statusCode,test.status,test.key);
      assert.equal(response.headers["cache-control"],"no-store",test.key);
      assert.equal(response.headers["content-type"],test.status===500?"application/json; charset=utf-8":"text/plain; charset=utf-8",test.key);
      if (test.status===500) assert.deepEqual(Object.keys(response.json()),["error"]);
      if ("body" in test) assert.equal(response.payload,test.status===200?expectedUri:test.body,test.key);
      assert.ok(!response.payload.includes(test.key));
      assert.deepEqual(trace,test.events,test.key);
      const result=await client.query("select last_used_at <> '2000-01-01 UTC'::timestamptz as touched from subscription_tokens where token=$1",[test.key]);
      assert.equal(result.rows[0]?.touched ?? null,test.touched,test.key);
      console.log("PG + Fastify PASS " + test.key);
    } finally { await app.close(); }
  }
} finally { await client.end(); }
