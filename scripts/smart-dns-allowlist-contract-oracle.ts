import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import ts from 'typescript';import {z} from 'zod';
import {SmartDnsClient,SmartDnsError} from '../src/smart-dns-allowlist.js';
const src=readFileSync('src/server.ts','utf8');
function handler(action:'add'|'remove'){const marker='app.post("/api/admin/smart-dns/allowlist/'+action+'", async (request, reply) => {';const start=src.indexOf(marker);assert.ok(start>=0);const begin=start+marker.length,end=src.indexOf('\n  });',begin);assert.ok(end>begin);let code=ts.transpileModule('const handler=async(request,reply)=>{'+src.slice(begin,end)+'};',{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;return new Function('requireRole','pool','z','SmartDnsClient','SmartDnsError',code+'\nreturn handler;')}
async function probe(action:'add'|'remove',body:unknown,configured:boolean,authorized:boolean){
 const trace:unknown[]=[];let code=200,location='',response:unknown;
 const original=globalThis.fetch;
 globalThis.fetch=(async (url:URL,init:RequestInit)=>{trace.push({method:init.method,path:new URL(String(url)).pathname+new URL(String(url)).search,body:init.body?JSON.parse(String(init.body)):null});assert.equal(new Headers(init.headers).get('X-Edge-Auth-Token'),'fixture-synthetic');return new Response(JSON.stringify({ok:true,ip:'192.0.2.1',until:10}),{status:200})}) as typeof fetch;
 try {
 const actual=handler(action)(async(_p:unknown,_r:unknown,reply:unknown,role:string)=>{trace.push('admin:'+role);return authorized?{login:'fixture'}:null},null,z,class extends SmartDnsClient{constructor(){super('http://127.0.0.1:8053',configured?'fixture-synthetic':'')}},SmartDnsError);
 const reply={code(n:number){code=n;return this},send(v:unknown){response=v;return this},redirect(v:string){code=302;location=v;return this}};
 try {await actual({body},reply)}catch(e){if(e instanceof z.ZodError)code=400;else throw e}
 return {action,body,configured,authorized,trace,code,location,response};
 } finally{globalThis.fetch=original}
}
const cases=[['add',{ip:'192.0.2.1'},true,true],['add',{ip:'::ffff:192.0.2.1',ttlHours:'1.5',source:'node-fixture'},true,true],['add',{ip:'192.0.2.1',ttlMs:'0x10',ttlHours:'10',source:''},true,true],['add',{ip:'192.0.2.1',ttlMs:'garbage',ttlHours:'2'},true,true],['add',{ip:'192.0.2.1',ttlMs:'-1'},true,true],['add',{ip:'192.0.2.1',ttlMs:'Infinity'},true,true],['remove',{ip:'2001:db8::1'},true,true],['remove',{ip:'legacy bad&key'},true,true],['add',{ip:1},true,true],['add',{ip:1},false,true],['remove',{ip:'x'},true,false]] as const;
async function main(){const output=[];for(const [a,b,c,d] of cases)output.push(await probe(a,b,c,d));writeFileSync('rust/bez-panel-server/tests/fixtures/smart-dns-allowlist-contract-oracle.json',JSON.stringify(output)+'\n');console.log('actual Node handler + mocked fetch',output.length)}
main().catch(e=>{console.error(e);process.exitCode=1})
