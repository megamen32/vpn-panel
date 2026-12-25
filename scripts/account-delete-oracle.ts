import ts from 'typescript';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {z} from 'zod';
import {deleteUser} from '../src/repository.js';
const source=readFileSync(new URL('../src/server.ts',import.meta.url),'utf8');
const marker='app.delete("/api/admin/users/:id", async (request, reply) => {';
const at=source.indexOf(marker);assert.ok(at>=0);
const begin=at+marker.length,end=source.indexOf('\n  });',begin);assert.ok(end>begin);
const js=ts.transpileModule('const handler=async(request,reply)=>{'+source.slice(begin,end)+'};',{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const factory=new Function('requireRole','pool','z','deleteUser',js+'\nreturn handler;');
async function probe(id:unknown,allowed=true,fail=false,affected=1){
 const trace:any[]=[];let code=200,body:unknown;const pool={async query(raw:string,args:unknown[]){trace.push({sql:raw.replace(/\s+/g,' ').trim(),args});if(fail)throw Error('fixture rollback');return {rowCount:affected,rows:[]};}};
 const reply={code(n:number){code=n;return this;},send(v:unknown){body=v;return this;}};
 const handler=factory(async(_p:unknown,_r:unknown,r:typeof reply,role:string)=>{trace.push({role});if(!allowed){r.code(401).send({error:'unauthorized'});return null}return {role:'admin'};},pool,z,deleteUser);
 try{const b=await handler({params:{id}},reply);if(b!==undefined)body=b;}catch(e){code=e instanceof z.ZodError?400:500}
 return {id,allowed,fail,affected,trace,code,body};
}
const good=await probe('7');assert.deepEqual(good.body,{ok:true});assert.deepEqual(good.trace,[{role:'admin'},{sql:"delete from accounts where id = $1 and role = 'user'",args:['7']}]);
const absent=await probe('999',true,false,0);assert.deepEqual(absent.body,{ok:true});const alias=await probe('07');assert.equal(alias.code,200);assert.deepEqual(alias.trace.at(-1).args,['07']);
const denied=await probe('7',false);assert.equal(denied.code,401);assert.equal(denied.trace.length,1);
const invalid=await probe(7);assert.equal(invalid.code,400);assert.equal(invalid.trace.length,1);
const rollback=await probe('7',true,true);assert.equal(rollback.code,500);assert.equal(rollback.body,undefined);
console.log(JSON.stringify({good,absent,alias,denied,invalid,rollback}));
