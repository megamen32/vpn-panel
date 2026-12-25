import assert from 'node:assert/strict';import {Pool} from 'pg';import {createUser} from '../src/repository.js';import {verifyPassword} from '../src/passwords.js';
const [lab,port,login,password]=process.argv.slice(2);
const pool=new Pool({host:lab+'/socket',port:Number(port),user:'fixture_owner',database:'postgres'});
async function project(login:string){
 const row=(await pool.query(`select a.login,a.display_name,a.password_hash,a.role,a.enabled,a.routing_enabled,a.endpoint_scope,vc.id as client_id,vc.xray_uuid,vc.enabled as client_enabled,st.token,st.enabled as token_enabled from accounts a join vpn_clients vc on vc.account_id=a.id join subscription_tokens st on st.client_id=vc.id and st.enabled where a.login=$1`,[login])).rows;
 assert.equal(row.length,1);const r=row[0];
 assert.equal(await verifyPassword(password,r.password_hash),true);assert.equal(await verifyPassword(password+'wrong',r.password_hash),false);
 assert.match(r.xray_uuid,/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
 assert.match(r.token,/^[A-Za-z0-9_-]{43}$/);assert.equal(Buffer.from(r.token,'base64url').length,32);
 const profiles=(await pool.query('select endpoint_id from client_profiles where client_id=$1 order by endpoint_id',[r.client_id])).rows.map(x=>x.endpoint_id);
 return {role:r.role,enabled:r.enabled,routing_enabled:r.routing_enabled,endpoint_scope:r.endpoint_scope,client_enabled:r.client_enabled,token_enabled:r.token_enabled,display_name:r.display_name,profiles};
}
async function main(){try{const native=await project(login);await createUser(pool,{login:'node-fixture-parity',displayName:'Fixture Name',password,xrayUuid:'00000000-0000-4000-8000-000000000099',endpointIds:['disabled-c','enabled-a','disabled-c']});const legacy=await project('node-fixture-parity');assert.deepEqual(native,legacy);assert.deepEqual(native.profiles,['disabled-c','enabled-a','enabled-b']);console.log('actual Node password verification + repository create PG parity');}finally{await pool.end()}}
main().catch(e=>{console.error(e.message);process.exitCode=1})
