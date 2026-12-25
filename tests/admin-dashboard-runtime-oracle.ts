import {adminPage} from '../src/pages.js';
import {loadLoginPresentation} from '../src/server.js';
import {listUsers,listEndpoints,getEndpointHealth,countAllDevices} from '../src/repository.js';
import {geoAutoDisplay} from '../src/geo-auto-status.js';
import {readFileSync} from 'node:fs';
import {Pool} from 'pg';import crypto from 'node:crypto';import {syncBuiltinESMExports} from 'node:module';import assert from 'node:assert/strict';
async function main(){
 const [lab,port,base,html,mode]=process.argv.slice(2);
 if(mode==='login'){process.stdout.write((await loadLoginPresentation())('admin'));return}
 const pool=new Pool({host:lab+'/socket',port:Number(port),user:'fixture_owner',database:'postgres'});
 const savedNow=Date.now,savedRandom=crypto.randomBytes;
 try{
  const actual=readFileSync(html,'utf8');
  const grants=[...actual.matchAll(/bezmac1\.(\d+)\.(\d+)\.([A-Za-z0-9_-]{22})\.[a-f0-9]{64}/g)];
  const nonce=grants.map(x=>Buffer.from(x[3],'base64url'));
  if(grants.length){const now=Number(grants[0][2])-259200;assert.ok(grants.every(g=>Number(g[2])-259200===now));Date.now=()=>now*1000;}
  let i=0;crypto.randomBytes=((n:number)=>{assert.equal(n,16);assert.ok(nonce[i]);return nonce[i++]}) as typeof crypto.randomBytes;syncBuiltinESMExports();
  let desync=null;try{desync=JSON.parse(readFileSync(lab+'/router-desync-status.json','utf8'))}catch{}
  const geoAuto=geoAutoDisplay({available:false,freshness:'unknown',updatedAt:null,groups:null,reason:'http_error',httpStatus:503});
  const users=await listUsers(pool),endpoints=await listEndpoints(pool),health=await getEndpointHealth(pool),totalDevices=await countAllDevices(pool);
  const out=adminPage({users,endpoints,health,baseUrl:base,totalDevices,desync,geoAuto} as Parameters<typeof adminPage>[0]);assert.equal(i,nonce.length);process.stdout.write(out);
 }finally{Date.now=savedNow;crypto.randomBytes=savedRandom;syncBuiltinESMExports();await pool.end()}
}
main().catch(e=>{console.error(e);process.exitCode=1})
