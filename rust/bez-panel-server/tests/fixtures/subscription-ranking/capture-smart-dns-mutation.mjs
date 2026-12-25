import assert from "node:assert/strict";
import {existsSync,lstatSync,realpathSync} from "node:fs";
import {basename,dirname,join} from "node:path";
import {fileURLToPath} from "node:url";
import pg from "pg";
const root=realpathSync(process.argv[2]);
assert.equal(dirname(root),"/tmp");
assert.match(basename(root),/^bezvpn-rank-pg\./);
assert.ok(existsSync(join(root,".bezvpn-disposable-rank-pg")));
const socket=join(root,"s");
assert.ok(lstatSync(join(socket,".s.PGSQL.55443")).isSocket());
process.env.VPN_PANEL_INFRA_CONFIG=fileURLToPath(new URL("../../../../../config/infrastructure.example.json",import.meta.url));
const {getUser,getSmartDnsClient,ensureSmartDnsClient,setSmartDnsClientEnabled}=await import("../../../../../src/repository.ts");
const pool=new pg.Pool({host:socket,port:55443,user:"rank_fixture_owner",database:"postgres",max:2,ssl:false});
try{
  assert.equal((await pool.query("show listen_addresses")).rows[0].listen_addresses,"");
  const disabledUser=await getUser(pool,"93001");
  const admin=await getUser(pool,"93003");
  const missingClient=await getUser(pool,"93004");
  const old=await getSmartDnsClient(pool,"93001");
  const toggled=await setSmartDnsClientEnabled(pool,"93001",false);
  const missing=await getSmartDnsClient(pool,"93002");
  const rotated=await ensureSmartDnsClient(pool,"93001");
  const generated=await ensureSmartDnsClient(pool,"93002");
  const paused=await setSmartDnsClientEnabled(pool,"93002",false);
  console.log(JSON.stringify({
    disabledUserStillEligible:!!disabledUser&&!disabledUser.enabled&&!disabledUser.client_enabled,
    adminDenied:admin===null,missingVpnClientDenied:missingClient===null,
    togglePreservesId:toggled.client_id===old.client_id,toggleDisables:!toggled.enabled,
    missingDnsClient:missing===null,rotateChangesId:rotated.client_id!==old.client_id,
    rotatePreservesCreatedAt:rotated.created_at===old.created_at,
    rotateEnables:rotated.enabled,rotate48LowerHex:/^[a-f0-9]{48}$/.test(rotated.client_id),
    createEnables:generated.enabled,create48LowerHex:/^[a-f0-9]{48}$/.test(generated.client_id),
    secondTogglePreservesId:paused.client_id===generated.client_id,secondToggleDisables:!paused.enabled,
  },null,2));
}finally{await pool.end()}
