import ts from 'typescript';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {z} from 'zod';
import crypto from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {ensureSmartDnsClient,setSmartDnsClientEnabled} from '../src/repository.js';
const src=readFileSync(new URL('../src/server.ts',import.meta.url),'utf8');
function factory(action:'generate'|'toggle'){
 const marker='app.post("/api/admin/users/:id/smart-dns/'+action+'", async (request, reply) => {';
 const at=src.indexOf(marker);assert.ok(at>=0);const begin=at+marker.length,end=src.indexOf('\n  });',begin);assert.ok(end>begin);
 const js=ts.transpileModule('const handler=async(request,reply)=>{'+src.slice(begin,end)+'};',{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 return new Function('requireRole','pool','z','getUser','getSmartDnsClient','ensureSmartDnsClient','setSmartDnsClientEnabled',js+'\nreturn handler;');
}
async function probe(action:'generate'|'toggle',body:unknown,allowed=true,user=true,existing=true,fail=false,id='7'){
 const trace:any[]=[];let code=200,location='',result:unknown,randoms=0,error:string|null=null;const old=crypto.randomBytes;
 const pool={async query(raw:string,args:unknown[]){const sql=raw.replace(/\s+/g,' ').trim();trace.push({step:'query',sql,args});if(fail)throw Object.assign(new Error('synthetic collision'),{code:'23505'});return {rows:[{account_id:id,client_id:'ab'.repeat(24),enabled:action==='generate'?true:args[1],created_at:'fixture',updated_at:'fixture'}]};}};
 const reply={code(n:number){code=n;return this;},send(v:unknown){result=v;return this;},redirect(path:string){code=302;location=path;return this;}};
 try{crypto.randomBytes=((n:number)=>{assert.equal(n,24);randoms++;return Buffer.alloc(n,0xab)}) as typeof crypto.randomBytes;syncBuiltinESMExports();
 const handler=factory(action)(async(_p:unknown,_r:unknown,r:typeof reply,role:string)=>{trace.push({step:'auth',role});if(!allowed){r.code(401).send({error:'unauthorized'});return null}return {role:'admin'};},pool,z,async(_p:unknown,target:string)=>{trace.push({step:'user',target});return user?{account_id:target,enabled:false,client_enabled:false}:null;},async(_p:unknown,target:string)=>{trace.push({step:'existing',target});return existing?{account_id:target,client_id:'cd'.repeat(24),enabled:false}:null;},async(p:unknown,target:string)=>{trace.push({step:'ensure',target});return ensureSmartDnsClient(p as Parameters<typeof ensureSmartDnsClient>[0],target);},async(p:unknown,target:string,enabled:boolean)=>{trace.push({step:'toggle',target,enabled});return setSmartDnsClientEnabled(p as Parameters<typeof setSmartDnsClientEnabled>[0],target,enabled);});
 try{await handler({params:{id},body},reply)}catch(e){error=e instanceof z.ZodError?'validation':(e as Error).message;code=e instanceof z.ZodError?400:500;}return{action,body,allowed,user,existing,fail,trace,code,location,result,randoms,error};}
 finally{crypto.randomBytes=old;syncBuiltinESMExports();}
}
const generated=await probe('generate',{});assert.equal(generated.code,302);assert.equal(generated.location,'/admin/users/7');assert.equal(generated.randoms,1);assert.deepEqual(generated.trace.map(x=>x.step),['auth','user','ensure','query']);assert.deepEqual(generated.trace.at(-1).args,['7','ab'.repeat(24)]);
const enabled=await probe('toggle',{enabled:'true',ignored:'x'});assert.equal(enabled.code,302);assert.equal(enabled.randoms,0);assert.deepEqual(enabled.trace.at(-1).args,['7',true]);
const disabled=await probe('toggle',{enabled:'false'});assert.deepEqual(disabled.trace.at(-1).args,['7',false]);
const denied=await probe('generate',{},false);assert.equal(denied.code,401);assert.equal(denied.randoms,0);
const missing=await probe('generate',{},true,false);assert.equal(missing.code,404);assert.deepEqual(missing.result,{error:'not found'});
const absent=await probe('toggle',{enabled:'true'},true,true,false);assert.equal(absent.code,404);assert.deepEqual(absent.result,{error:'smart dns client not found'});
const invalid=[];for(const enabled of [true,false,'TRUE','',null,['true','false']]){const r=await probe('toggle',{enabled});assert.equal(r.code,400);assert.deepEqual(r.trace.map(x=>x.step),['auth']);invalid.push(r)}
const collision=await probe('generate',{},true,true,true,true);assert.equal(collision.code,500);assert.equal(collision.location,'');
const alias=await probe('generate',{},true,true,true,false,'02');assert.equal(alias.code,302);assert.equal(alias.location,'/admin/users/02');assert.equal(alias.trace.at(-1).args[0],'02');
console.log(JSON.stringify({generated,enabled,disabled,denied,missing,absent,invalid,collision,alias}));
