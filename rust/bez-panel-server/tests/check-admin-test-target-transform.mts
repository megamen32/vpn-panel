import {mkdtemp,readFile,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {setVpnTestTargetEnabled} from "../../../src/vpn-test-targets.ts";
const base={schemaVersion:1,meta:{keep:"opaque"},httpChecks:[{id:"telegram",enabled:true}],testTargets:[{id:"a",sshHost:"fixture.invalid",transport:{opaque:true}},{id:"b",enabled:false},{id:"a",enabled:false,other:7}]};
const cases=[
 {plan:base,id:"a",enabled:true},
 {plan:base,id:"b",enabled:false},
 {plan:base,id:"absent",enabled:true},
 {plan:{...base,testTargets:[...base.testTargets,{enabled:true}]},id:"a",enabled:true},
 {plan:{...base,testTargets:null},id:"a",enabled:true}
];
const root=await mkdtemp(join(tmpdir(),"bez-target-plan-fixture-"));
let results=[];
try{
 for(const c of cases){
  const file=join(root,"plan.json"),old=JSON.stringify(c.plan);
  await writeFile(file,old,{mode:0o600});
  try{const response=await setVpnTestTargetEnabled(c.id,c.enabled,file);results.push({...c,expected:{next:JSON.parse(await readFile(file,"utf8")),reply:{target:response}}})}
  catch(e){if(await readFile(file,"utf8")!==old)throw Error("legacy failed mutation изменил файл");results.push({...c,error:String(e.message).startsWith("unknown test target:")?"UnknownTarget":"InvalidPlan"})}
 }
}finally{await rm(root,{recursive:true,force:true})}
await writeFile(new URL("./admin-test-target-transform.json",import.meta.url),JSON.stringify(results)+"\n");
