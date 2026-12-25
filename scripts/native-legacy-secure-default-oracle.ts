import ts from "typescript";import assert from "node:assert/strict";import {execFileSync} from "node:child_process";import {readFileSync} from "node:fs";
const baseline=execFileSync("git",["show","5001918bc34b937b39cd4100aa770125d71edb08:src/server.ts"],{encoding:"utf8"});
const current=readFileSync("src/server.ts","utf8");
const transpile=(s:string)=>ts.transpileModule(s,{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
function build(source:string,secure:any){const sf=ts.createSourceFile("server.ts",source,ts.ScriptTarget.Latest,true);
function find(pred:(n:ts.Node)=>boolean){const out:ts.Node[]=[];function go(n:ts.Node){if(pred(n))out.push(n);ts.forEachChild(n,go)}go(sf);return out;}
const writes:any[]=[];const save=async(cfg:any)=>writes.push(structuredClone(cfg));
const helper=find(n=>ts.isFunctionDeclaration(n)&&n.name?.text==="mutateSecureVps");
const mutate=helper.length?new Function("guardedSecure","secure","secureConfigPath","saveSecureConfig",transpile(helper[0].getText(sf))+"\nreturn mutateSecureVps;")(null,secure,"fixture",save):undefined;
return{writes,mutate,save,handler(method:string,allowed:boolean){
 const call=find(n=>ts.isCallExpression(n)&&n.expression.getText(sf)===`app.${method}`&&n.arguments[0]?.getText(sf)==='"/api/admin/vps/config"');assert.equal(call.length,1);
 const cb=(call[0] as ts.CallExpression).arguments[1];const js=transpile("const handler="+cb.getText(sf)+";");
 return new Function("requireRole","pool","secure","secureConfigPath","saveSecureConfig","mutateSecureVps","guardedSecure","config","LegacySecureOwnerConflict","sameFixtureSecureOrigin",js+"\nreturn handler;")(
 async(_p:unknown,_r:unknown,r:any)=>{if(!allowed){r.code(401).send({error:"unauthorized"});return null}return {role:"admin"};},{},secure,"fixture",save,mutate,null,{publicBaseUrl:"https://fixture.invalid"},class Never extends Error{},()=>false);
},async migrate(){const ifs=find(n=>ts.isIfStatement(n)&&n.expression.getText(sf)==="secure.vps_list.length === 0 && secure.vps.host");assert.equal(ifs.length,1);
 const logs:string[]=[];const f=new Function("secure","secureConfigPath","saveSecureConfig","mutateSecureVps","console",transpile("const work=async()=>{"+ifs[0].getText(sf)+"};")+"\nreturn work;")(secure,"fixture",save,mutate,{log:(s:string)=>logs.push(s)});await f();return logs;}};
}
const row=(id:string)=>({id,host:id+".invalid",label:id,port:22,username:"root",password:"synthetic",private_key:"",passphrase:""});
const cases=[["post",{},true],["post",{host:"a",label:"duplicate"},true],["post",{host:"c.invalid",label:"C",port:2222},false],["post",{host:"c.invalid",label:"C",port:2222},true],["put",{id:"none"},true],["put",{id:"a",label:"new",port:0,password:""},true],["delete",{id:"none"},true],["delete",{id:"a"},true],["delete",{},true]] as const;
for(const [method,body,allowed] of cases){
 async function run(source:string){const secure={vps_list:[row("a"),row("b")]};const o=build(source,secure);let status=200,response:unknown;const reply={code(n:number){status=n;return this;},send(v:unknown){response=v;return this;}};const fn=o.handler(method,allowed);
 const result=await fn({body,headers:{origin:"https://other.invalid"}},reply);if(result!==reply&&result!==undefined)response=result;return{status,response,secure,writes:o.writes};}
 assert.deepEqual(await run(current),await run(baseline),method+JSON.stringify(body));
}
for(const source of [baseline,current]){const secure={vps_list:[],vps:{host:"old.invalid",port:22,username:"root",password:"fixture",private_key:"",passphrase:"",label:"Old"}};const o=build(source,secure);const logs=await o.migrate();assert.equal(o.writes.length,1);assert.deepEqual(secure.vps_list,[{id:"old-invalid",...secure.vps}]);assert.equal(logs.length,1);}
console.log("actual default Node route contract parity: 9 synthetic HTTP handler cases, 2 startup migration executions");
