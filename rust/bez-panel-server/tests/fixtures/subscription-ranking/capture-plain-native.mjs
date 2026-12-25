import assert from "node:assert/strict";
import {existsSync, lstatSync, realpathSync} from "node:fs";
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
const {bundleByToken,plainSubscription,v2raySubscription}=await import("../../../../../src/subscriptions.ts");
const pool=new pg.Pool({host:socket,port:55443,user:"rank_fixture_http",database:"postgres",max:2,ssl:false});
try{
  assert.equal((await pool.query("show listen_addresses")).rows[0].listen_addresses,"");
  const defaults={sni:"default.fixture.invalid",fingerprint:"chrome",flow:"legacy-flow",fragment:"fixture 1-3"};
  const bundle=await bundleByToken(pool,"fixture-plain-native-ok");
  const plain=plainSubscription(bundle,{defaults});
  const v2ray=v2raySubscription(bundle,{defaults});
  const empty=plainSubscription(await bundleByToken(pool,"fixture-plain-native-empty"),{defaults});
  assert.equal(empty,"\n");
  assert.equal(plain.trim().split("\n").length,3);
  assert.match(plain,/\?2=two&10=ten&z=legacy-z&target=path\+%26\+value&security=reality/);
  assert.match(plain,/\?1=one\+index&10=ten&a=one&z=last&host=/);
  console.log(JSON.stringify({defaults,plain,v2ray,empty},null,2));
}finally{await pool.end();}
