import {fileURLToPath} from "node:url";
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,writeFile,readFile,rm,stat} from "node:fs/promises";
import {join} from "node:path";
process.env.VPN_PANEL_INFRA_CONFIG=fileURLToPath(new URL("../config/infrastructure.example.json",import.meta.url));
const {FixtureLegacySecureState}=await import("../src/secure-owner-adapter.js");
const RAW=String.raw`{ "nodes" : [], "foreign" : {"decimal":1.2300e+4,"huge":123456789012345678901}, "vps_list" : [ {"id":"a","host":"a.invalid","label":"A","password":"synthetic\u0031","unknown":{"n":123456789012345678901}}, {"id":"b","host":"b.invalid","label":"B","other":1.23e+7} ], "tail":{"secret":"fixture-only"} }`;
async function fixture(fn:(file:string)=>Promise<void>,raw=RAW){
 const root=await mkdtemp("/tmp/bezvpn-legacy-fence-");const file=join(root,"secure.json");
 try{await writeFile(file,raw,{mode:0o600});await fn(file);}finally{await rm(root,{recursive:true,force:true});}
}
test("exact protected raw splice and published view only after commit",{skip:process.platform!=="linux"},async()=>fixture(async file=>{
 const state=await FixtureLegacySecureState.open(file);assert.equal(state.view.vps_list[0].label,"A");
 const v=await state.mutate(c=>{c.vps_list[0].label="Changed";return 7});assert.equal(v,7);
 const after=await readFile(file,"utf8");assert.equal(after,RAW.replace('"label":"A"','"label":"Changed"'));
 assert.equal(state.view.vps_list[0].label,"Changed");const inode=(await stat(file)).ino;
 await state.mutate(c=>{c.vps_list[0].label="Changed"});assert.equal((await stat(file)).ino,inode);
 await assert.rejects(state.mutate(c=>{c.happ.auth_key="must-not-write";}),/secure fixture owner admission denied/);
 assert.equal(state.view.happ.auth_key,"");assert.equal(await readFile(file,"utf8"),after);
}));
test("concurrent stale proposals and external drift never publish memory",{skip:process.platform!=="linux"},async()=>fixture(async file=>{
 const s=await FixtureLegacySecureState.open(file);
 const results=await Promise.allSettled([s.mutate(c=>{c.vps_list[0].label="Left"}),s.mutate(c=>{c.vps_list[1].label="Right"})]);
 assert.equal(results.filter(r=>r.status==="fulfilled").length,1);
 const current=await readFile(file,"utf8");assert.equal(JSON.parse(current).vps_list[0].label,s.view.vps_list[0].label);assert.equal(JSON.parse(current).vps_list[1].label,s.view.vps_list[1].label);
 const old=s.view.vps_list[0].label;await writeFile(file,current.replace('"tail":','"externallyChanged":'));
 await assert.rejects(s.mutate(c=>{c.vps_list[0].label="No";}),/secure fixture owner admission denied/);
 assert.equal(s.view.vps_list[0].label,old);
}));
test("legacy migration without existing list, duplicate unknown keys and native marker deny",{skip:process.platform!=="linux"},async()=>{
 const raw=String.raw`{"nodes":[],"vps":{"host":"old.invalid","label":"Old"},"unknown":{"n":1.2300e+4}}`;
 await fixture(async file=>{
  const s=await FixtureLegacySecureState.open(file);
  await s.mutate(c=>{c.vps_list.push({...c.vps,id:"old-invalid"})});
  const current=await readFile(file,"utf8");assert.ok(current.startsWith(raw.slice(0,-1)));assert.equal(JSON.parse(current).vps_list[0].id,"old-invalid");
  const marker=join(file.slice(0,-12),".secure.native-owner");await writeFile(marker,"unknown",{mode:0o600});
  await assert.rejects(FixtureLegacySecureState.open(file),/secure fixture owner admission denied/);
  await assert.rejects(s.mutate(c=>{c.vps_list[0].label="No"}),/secure fixture owner admission denied/);
  assert.equal(await readFile(file,"utf8"),current);
 },raw);
 await fixture(async file=>assert.rejects(FixtureLegacySecureState.open(file),/secure fixture owner admission denied/),'{"nodes":[],"unknown":{"x":1,"x":2}}');
});
test("only synchronous typed proposals and unique observed VPS identities are admitted",{skip:process.platform!=="linux"},async()=>{
 await fixture(async file=>{
    const s=await FixtureLegacySecureState.open(file);await assert.rejects(s.mutate(async c=>{c.vps_list[0].label="Async";await Promise.resolve();}),/secure fixture owner admission denied/);
    assert.equal(await readFile(file,"utf8"),RAW);assert.equal(s.view.vps_list[0].label,"A");
 });
 const duplicate=RAW.replace('"id":"b"','"id":"a"');
 await fixture(async file=>assert.rejects(FixtureLegacySecureState.open(file),/secure fixture owner admission denied/),duplicate);
});
