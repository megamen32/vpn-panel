import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,readFile,writeFile,mkdir,rm,rmdir} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {setVpnTestTargetEnabled} from "../src/vpn-test-targets.js";

test("legacy target writer refuses canonical native owner and active lock before write",async()=>{
 const root=await mkdtemp(join(tmpdir(),"bez-test-plan-owner-fixture-"));
 try{
  const path=join(root,"test-plan.json");
  const source={httpChecks:[],testTargets:[{id:"fixture",enabled:false,sshHost:"fixture.invalid",opaque:{keep:1}}],other:{keep:"yes"}};
  const original=JSON.stringify(source)+"\n";
  await writeFile(path,original,{mode:0o600});
  await writeFile(path+".native-owner","fixture-native-owner",{mode:0o600});
  await assert.rejects(()=>setVpnTestTargetEnabled("fixture",true,path));
  assert.equal(await readFile(path,"utf8"),original);
  await rm(path+".native-owner");
  await mkdir(path+".owner-lock",{mode:0o700});
  await assert.rejects(()=>setVpnTestTargetEnabled("fixture",true,path));
  assert.equal(await readFile(path,"utf8"),original);
  await rmdir(path+".owner-lock");
  assert.deepEqual(await setVpnTestTargetEnabled("fixture",true,path),{id:"fixture",enabled:true});
  source.testTargets[0].enabled=true;
  assert.deepEqual(JSON.parse(await readFile(path,"utf8")),source);
 }finally{await rm(root,{recursive:true,force:true});}
});
