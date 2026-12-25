// Real legacy route dependencies against the isolated fixture only; no server or provider.
import {readFileSync} from "node:fs";
import crypto from "node:crypto";
import {syncBuiltinESMExports} from "node:module";
import assert from "node:assert/strict";
import pg from "pg";
import {getUser,listEndpoints,getEndpointHealth,getHappInstall,getHwidsForAccount,getSmartDnsClient} from "../src/repository.js";
import {bundleByAccount,linkSlots} from "../src/subscriptions.js";
import {getBezDeviceReports} from "../src/bez-support.js";
import {userDetailPage} from "../src/pages.js";
process.env.TZ="UTC";
const [root,port,target,baseUrl,htmlPath]=process.argv.slice(2);
const native=readFileSync(htmlPath,"utf8");
const grants=[...new Set(native.match(/bez(?:mac|win)1\.[0-9]+\.[0-9]+\.[A-Za-z0-9_-]{22}\.[0-9a-f]{64}/g)??[])];
assert.ok(grants.length===0||grants.length===3);
const parts=grants.map(g=>g.split("."));
const now=parts.length? (Number(parts[0][2])-259200)*1000:Date.now();
if(parts.length){assert.deepEqual(parts.map(p=>p[0]),["bezmac1","bezmac1","bezwin1"]);assert.ok(parts.every(p=>p[1]===target&&Number(p[2])===now/1000+259200));assert.equal(new Set(parts.map(p=>p[3])).size,3)}
const nonce=parts.map(p=>Buffer.from(p[3],"base64url"));
const pool=new pg.Pool({host:root+"/socket",port:Number(port),user:"fixture_owner",database:"postgres"});
const realNow=Date.now,realRandom=crypto.randomBytes;let index=0;
try{
 Date.now=()=>now;
 const user=await getUser(pool,target);assert.ok(user);
 assert.equal(grants.length,user.token?3:0);
 const bundle=await bundleByAccount(pool,target),happInstall=await getHappInstall(pool,target),hwids=happInstall?await getHwidsForAccount(pool,target):[],smartDnsClient=await getSmartDnsClient(pool,target),bezDevices=await getBezDeviceReports(pool,target),endpoints=await listEndpoints(pool),health=await getEndpointHealth(pool);
 const secure={defaults:{flow:"fixture-flow",sni:"fixture.example.test",fingerprint:"firefox",fragment:undefined},happ:{provider_code:"fixtureProvider"}} as Parameters<typeof userDetailPage>[0]["secure"];
 const slots=bundle?linkSlots(bundle,secure):[];
 crypto.randomBytes=(size=>{assert.equal(size,16);assert.ok(index<nonce.length);return nonce[index++]}) as typeof crypto.randomBytes;syncBuiltinESMExports();
 const html=userDetailPage({bezDevices,user,endpoints,health,slots,happInstall,hwids,smartDnsClient,smartDnsMobileconfigUrl:smartDnsClient?.enabled&&user.token?baseUrl+"/sub/"+user.token+"/smart-dns.mobileconfig":undefined,baseUrl,secure});
 assert.equal(index,nonce.length);process.stdout.write(html);
}finally{Date.now=realNow;crypto.randomBytes=realRandom;syncBuiltinESMExports();await pool.end()}
