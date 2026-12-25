import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const auth=readFileSync(new URL("../../../src/auth.ts",import.meta.url), "utf8");
const native=readFileSync(new URL("../src/session_issuance_sqlx.rs",import.meta.url), "utf8");
const expected=native.match(/const INSERT_SESSION: &str = r#"([\s\S]*?)"#;/)?.[1];
assert.ok(expected);
const days=Number(auth.match(/^const SESSION_DAYS = (\d+);$/m)?.[1]);
assert.equal(days,30);
const a=auth.indexOf("export async function loginAccount("), b=auth.indexOf("export async function accountFromRequest(",a);
assert.ok(a>=0&&b>a);
const block=auth.slice(a,b);
const body=block.slice(block.indexOf(" {")+2,block.lastIndexOf("}"));
const norm=sql=>sql.trim().replace(/\s+/g," ");
const row={id:"9001",role:"user"};
const sid="fixture-session", journey=[];
for(const [caseName,eligible,fail] of [
  ["verified and committed",true,false], ["denied",false,false], ["insert failed",true,true],
]){
  const check=async(_db,login,password,role)=>{
    assert.deepEqual([login,password,role],["fixture-login","fixture-password","user"]);
    journey.push("trusted-verifier"); return eligible?row:null;
  };
  const make=(count)=>{assert.equal(count,36);journey.push("generate");return sid;};
  const login=new Function("accountForCredentials","randomToken","SESSION_DAYS",
    "return async function(pool, login, password, role) {"+body+"}")(check,make,days);
  const pool={async query(sql,args) {
    journey.push("insert"); assert.equal(norm(sql),norm(expected));
    assert.deepEqual(args,[sid,row.id]);
    if(fail) throw new Error("fixture insert refused");
    return {};
  }};
  const call=()=>login(pool,"fixture-login","fixture-password","user");
  if(fail) await assert.rejects(call, /fixture insert refused/);
  else assert.deepEqual(await call(), eligible?{account:row,sessionId:sid}:null);
  assert.deepEqual(journey.splice(0), eligible?["trusted-verifier","generate","insert"]:["trusted-verifier"]);
  console.log("PASS issuance SQL baseline",caseName);
}
