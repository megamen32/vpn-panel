import {fileURLToPath} from "node:url";
import test from "node:test";
import assert from "node:assert/strict";
import ts from "typescript";
import Fastify from "fastify";
import {readFileSync} from "node:fs";
import {mkdtemp,readFile,writeFile,rm} from "node:fs/promises";
import {join,resolve} from "node:path";
import {spawnSync} from "node:child_process";
import type {FixtureLegacySecureState as FixtureState} from "../src/secure-owner-adapter.js";
process.env.VPN_PANEL_INFRA_CONFIG=fileURLToPath(new URL("../config/infrastructure.example.json",import.meta.url));
const {FixtureLegacySecureState,LegacySecureOwnerConflict,sameFixtureSecureOrigin}=await import("../src/secure-owner-adapter.js");
const source=readFileSync(new URL("../src/server.ts",import.meta.url),"utf8");
const sf=ts.createSourceFile("server.ts",source,ts.ScriptTarget.Latest,true);
function one(p:(n:ts.Node)=>boolean){const nodes:ts.Node[]=[];function go(n:ts.Node){if(p(n))nodes.push(n);ts.forEachChild(n,go)}go(sf);assert.equal(nodes.length,1);return nodes[0]}
const transpile=(s:string)=>ts.transpileModule(s,{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const BASE="https://fixture.invalid";
const raw=String.raw`{"nodes":[],"foreign":{"n":123456789012345678901},"vps_list":[{"id":"a","host":"a.invalid","label":"A","password":"old","x":1.2300e+4}]}`;
async function fixture(fn:(file:string)=>Promise<void>){const root=await mkdtemp("/tmp/bezvpn-legacy-fence-");const file=join(root,"secure.json");try{await writeFile(file,raw,{mode:0o600});await fn(file);}finally{await rm(root,{recursive:true,force:true});}}
function route(method:"post"|"put"|"delete"){
 const call=one(n=>ts.isCallExpression(n)&&n.expression.getText(sf)===`app.${method}`&&n.arguments[0]?.getText(sf)==='"/api/admin/vps/config"') as ts.CallExpression;
 const js=transpile("const handler="+call.arguments[1].getText(sf)+";");
 return new Function("requireRole","pool","secure","secureConfigPath","saveSecureConfig","mutateSecureVps","guardedSecure","config","LegacySecureOwnerConflict","sameFixtureSecureOrigin",js+"\nreturn handler");
}
function actualMutation(s:FixtureState,file:string){
 const decl=one(n=>ts.isFunctionDeclaration(n)&&n.name?.text==="mutateSecureVps");
 return new Function("guardedSecure","secure","secureConfigPath","saveSecureConfig",transpile(decl.getText(sf))+"\nreturn mutateSecureVps;")(
    s,s.view,file,async()=>{throw new Error("unguarded legacy save called");});
}
async function request(s:FixtureState,file:string,method:"post"|"put"|"delete",body:unknown,allowed=true,origin=BASE){
 let status=200,response:unknown;const reply={code(n:number){status=n;return this;},send(v:unknown){response=v;return this;}};
 const handler=route(method)(async(_p:unknown,_r:unknown,r:typeof reply,role:string)=>{assert.equal(role,"admin");if(!allowed){r.code(401).send({error:"unauthorized"});return null}return {role:"admin"};},
 {},s.view,file,async()=>{throw new Error("unguarded legacy save called");},actualMutation(s,file),s,{publicBaseUrl:BASE},LegacySecureOwnerConflict,sameFixtureSecureOrigin);
 try{const result=await handler({body,headers:{origin}},reply);if(result!==reply&&result!==undefined)response=result;}catch(e){if(e instanceof LegacySecureOwnerConflict){status=409;response={error:e.message};}else throw e;}
 return {status,response};
}
test("actual central route handlers use admitted exact CAS for fixture create/update/delete",{skip:process.platform!=="linux"},async()=>fixture(async file=>{
 const s=await FixtureLegacySecureState.open(file);
 assert.equal((await request(s,file,"post",{host:"b.invalid",label:"B"},false)).status,401);
 assert.equal((await request(s,file,"post",{host:"b.invalid",label:"B"},true,"https://other.invalid")).status,403);
 assert.equal(await readFile(file,"utf8"),raw);
 const created=await request(s,file,"post",{host:"b.invalid",label:"B",password:"synthetic"});assert.deepEqual(created,{status:200,response:{ok:true,id:"b-invalid"}});
 const updated=await request(s,file,"put",{id:"a",label:"Changed",password:""});assert.deepEqual(updated,{status:200,response:{ok:true}});
 let body=await readFile(file,"utf8");assert.ok(body.includes('"foreign":{"n":123456789012345678901}'));assert.ok(body.includes('"x":1.2300e+4'));assert.equal(JSON.parse(body).vps_list[0].password,"");
 assert.equal((await request(s,file,"delete",{id:"b-invalid"})).status,200);
 assert.equal((await request(s,file,"delete",{id:"a"})).status,400);
 body=await readFile(file,"utf8");const old=s.view.vps_list[0].label;
 await writeFile(file,body.replace('"foreign":','"changedExternally":'));
 assert.equal((await request(s,file,"put",{id:"a",label:"No"})).status,409);
 assert.equal(s.view.vps_list[0].label,old);
}));
test("actual opted-in startup denies native marker before database admission",{skip:process.platform!=="linux"},async()=>fixture(async file=>{
 const main=one(n=>ts.isFunctionDeclaration(n)&&n.name?.text==="main");
 const startup=main.getText(sf);
 assert.ok(startup.indexOf("FixtureLegacySecureState.open")>0&&startup.indexOf("FixtureLegacySecureState.open")<startup.indexOf("createPool(config)"));
 const root=resolve(file,"..");await writeFile(join(root,".secure.native-owner"),"unknown",{mode:0o600});
 const loader=process.env.BEZ_LEGACY_BRIDGE_TSX||fileURLToPath(new URL("../node_modules/tsx/dist/loader.mjs",import.meta.url));
 const cwd=resolve(new URL("..",import.meta.url).pathname);
 const p=spawnSync(process.execPath,["--import",loader,join(cwd,"src/server.ts")],{cwd,timeout:60000,encoding:"utf8",env:{
    PATH:"/usr/bin:/bin",HOME:root,DATABASE_URL:"postgresql://fixture@127.0.0.1:1/fixture",VPN_PANEL_SECURE_CONFIG:file,
    VPN_PANEL_LEGACY_SECURE_FIXTURE:"1",VPN_PANEL_INFRA_CONFIG:join(cwd,"config/infrastructure.example.json"),
    VPN_PANEL_SERVICE_CATALOG:join(root,"draft.json"),VPN_PANEL_ADMIN_PASSWORD:"synthetic",PORT:"0",
 }});
 assert.equal(p.signal,null);assert.notEqual(p.status,0);assert.ok(p.stderr.includes("secure fixture owner admission denied"));assert.ok(!p.stderr.includes("ECONNREFUSED"));
 assert.equal(await readFile(file,"utf8"),raw);
}));

test("Fastify JSON injection through actual central callbacks and fixture owner",{skip:process.platform!=="linux"},async()=>fixture(async file=>{
 const s=await FixtureLegacySecureState.open(file);const app=Fastify({logger:false});
 const requireRole=async(_p:unknown,r:any,reply:any,role:string)=>{assert.equal(role,"admin");if(r.headers.authorization!=="fixture-admin"){reply.code(401).send({error:"unauthorized"});return null}return {role:"admin"};};
 for(const method of ["post","put","delete"] as const){
    const handler=route(method)(requireRole,{},s.view,file,async()=>{throw new Error("unguarded save");},actualMutation(s,file),s,{publicBaseUrl:BASE},LegacySecureOwnerConflict,sameFixtureSecureOrigin);
    app[method]("/api/admin/vps/config",handler);
 }
 app.setErrorHandler((e,_request,reply)=>reply.code(e instanceof LegacySecureOwnerConflict?409:500).send({error:e instanceof Error?e.message:"fixture error"}));
 try{
    const url="/api/admin/vps/config";const body={host:"b.invalid",label:"B"};
    assert.equal((await app.inject({method:"POST",url,payload:body,headers:{origin:BASE}})).statusCode,401);
    assert.equal((await app.inject({method:"POST",url,payload:body,headers:{origin:"https://other.invalid",authorization:"fixture-admin"}})).statusCode,403);
    assert.equal(await readFile(file,"utf8"),raw);
    const headers={origin:BASE,authorization:"fixture-admin"};
    const created=await app.inject({method:"POST",url,payload:body,headers});assert.equal(created.statusCode,200);assert.deepEqual(created.json(),{ok:true,id:"b-invalid"});
    const changed=await app.inject({method:"PUT",url,payload:{id:"a",label:"Changed"},headers});assert.equal(changed.statusCode,200);
    const deleted=await app.inject({method:"DELETE",url,payload:{id:"b-invalid"},headers});assert.equal(deleted.statusCode,200);
    const current=await readFile(file,"utf8");assert.equal(JSON.parse(current).vps_list[0].label,"Changed");assert.ok(current.includes('"x":1.2300e+4'));
    await writeFile(file,current.replace('"foreign":','"other":'));
    const conflict=await app.inject({method:"PUT",url,payload:{id:"a",label:"Stale"},headers});assert.equal(conflict.statusCode,409);
    assert.equal(s.view.vps_list[0].label,"Changed");
 }finally{await app.close();}
}));
