import ts from 'typescript';import {readFileSync} from 'node:fs';import assert from 'node:assert/strict';import {z} from 'zod';import {upsertEndpointHealth} from '../src/repository.js';import {checkBearerKey} from '../src/api-key.js';
const source=readFileSync(new URL('../src/server.ts',import.meta.url),'utf8');const marker='app.post("/api/admin/endpoint-health", async (request, reply) => {';
const at=source.indexOf(marker);assert.ok(at>=0);const begin=at+marker.length,end=source.indexOf('\n  });',begin);assert.ok(end>begin);
const js=ts.transpileModule('const handler=async(request,reply)=>{'+source.slice(begin,end)+'};',{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const factory=new Function('accountFromRequest','checkHealthApiKey','pool','z','upsertEndpointHealth',js+'\nreturn handler;');
async function probe(body:unknown,role:string|null='admin',key=false,failAt=-1){
 const trace:any[]=[];let code=200,result:unknown;
 const pool={async query(raw:string,args:unknown[]){trace.push({sql:raw.replace(/\s+/g,' ').trim(),args});if(trace.length===failAt)throw Error('fixture second statement failure');return {rows:[]};}};
 const reply={code(n:number){code=n;return this;},send(v:unknown){result=v;return this;}};
 const handler=factory(async()=>role?{role}:null,(request:any)=>checkBearerKey(request.headers,'fixture-health-key'),pool,z,upsertEndpointHealth);
 try{const v=await handler({body,headers:key?{authorization:'Bearer fixture-health-key'}:{}},reply);if(v!==undefined)result=v;}catch(e){code=e instanceof z.ZodError?400:500;}
 return {body,role,key,failAt,trace,code,result};
}
const body={results:[{endpoint:'first',latency_ms:25,speed_mbps:12.5,exit_ip:'fixture-ip',pass:7,fail:0,sites:[{label:'fixture',code:'200',ms:25.5,ok:true,ignore:'strip'}],extra:'strip'},{endpoint:'ignored',error:'failed'},{endpoint:'second',latency_ms:null,speed_mbps:null,exit_ip:null,error:''},{endpoint:'first',pass:0,fail:3}]};
const good=await probe(body);assert.deepEqual(good.result,{ok:true,updated:4});assert.equal(good.trace.length,3);assert.deepEqual(good.trace[0].args,['first',25,12.5,'fixture-ip',7,0,JSON.stringify([{label:'fixture',code:'200',ms:25.5,ok:true}])]);assert.deepEqual(good.trace[1].args,['second',null,null,null,0,0,'[]']);assert.equal(good.trace[2].args[0],'first');
const anonymous=await probe(body,null,false);assert.equal(anonymous.code,401);assert.equal(anonymous.trace.length,0);
const ordinary=await probe(body,'user',false);assert.equal(ordinary.code,403);assert.equal(ordinary.trace.length,0);
const bearer=await probe(body,null,true);assert.equal(bearer.code,200);
const userBearer=await probe(body,'user',true);assert.equal(userBearer.code,200);
const invalid=[];for(const value of [null,{}, {results:'bad'},{results:[{endpoint:1}]},{results:[{endpoint:'first',pass:null}]},{results:[{endpoint:'first',sites:[{label:'x',ok:true}]}]},{results:[{endpoint:'first',error:1}]}]){const r=await probe(value);assert.equal(r.code,400);assert.equal(r.trace.length,0);invalid.push(r)}
const empty=await probe({results:[]});assert.deepEqual(empty.result,{ok:true,updated:0});
const partial=await probe(body,'admin',false,2);assert.equal(partial.code,500);assert.equal(partial.trace.length,2);
const noninteger=await probe({results:[{endpoint:'first',latency_ms:1.5,pass:2.5},{endpoint:'ignored',error:'skip',latency_ms:1.5}]});assert.equal(noninteger.code,200);assert.equal(noninteger.trace.length,1); // real PG rejects these integer casts; mock trace confirms Zod permits.
console.log(JSON.stringify({good,anonymous,ordinary,bearer,userBearer,invalid,empty,partial,noninteger}));
