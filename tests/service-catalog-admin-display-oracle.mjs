import {loadSmartEdgeConfig,serviceTargetCapabilities} from "../src/smart-edge-config.ts";
import {readFile,mkdtemp,writeFile,rm,unlink} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
const infra=JSON.parse(await readFile(resolve("config/infrastructure.example.json"),"utf8"));
const preset=Object.keys(infra.smartEdgePresets)[0];
if(!preset)throw Error("public example has no edge preset");
const reg=infra.vpsRegistry.find(row=>row.id===preset);
const secret="SYNTHETIC-NEVER-EXPORT";
const secure=(vps_list=[])=>({nodes:[],vps_list});
const vps=(id,host,label,username="fixture-admin")=>({id,host,label,username,port:22,password:secret,private_key:secret,passphrase:secret});
const cases=[
 ["defaults",secure(),null,null,null],
 ["known-vps",secure([vps(preset,reg.sshHost,"Known fixture")]),null,{activeEdgeId:"unknown"},null],
 ["unknown-vps",secure([vps("fixture-unknown","unknown.example.test","Unknown fixture")]),null,null,null],
 ["override-replace",secure(),[
   {id:preset,sshHost:"fixture.example.test",publicIp:"203.0.113.8",sshUser:"test-user",label:"Replacement",
    ownSni:["one.example.test"],specialRoutes:[{sni:" special.example.test ",backend:" 127.0.0.1:1234 ",label:"omitted"}],
    private_key:secret,password:secret},
   {id:"a-2",sshHost:"2.example.test",publicIp:"203.0.113.2"},
   {id:"a-10",sshHost:"10.example.test",publicIp:"203.0.113.10"},
 ],{activeEdgeId:"a-2",lastAction:"validate",lastActionAt:"2026-01-01T00:00:00Z",lastActionStatus:"ok",lastActionOutput:"synthetic safe output",lastPrimaryIp:secret},"synthetic safe output"],
 ["ignore-incomplete",secure(),{targets:[{id:"invalid",sshHost:"",publicIp:"203.0.113.2"}]},null,null],
];
const targetKeys=["id","label","sshHost","sshUser","publicIp","streamConfigPath","ownSni","ownBackend","edgeBackend"];
const stateKeys=["activeEdgeId","lastAction","lastActionStatus","lastActionOutput"];
const out=[];
const root=await mkdtemp(join(tmpdir(),"bez-edge-page-oracle-"));
try {
 const overridesPath=join(root,"targets.json"),statePath=join(root,"state.json");
 process.env.VPN_PANEL_SMART_EDGE_TARGETS=overridesPath;
 process.env.VPN_PANEL_SMART_EDGE_STATE=statePath;
 for(const [id,secure,overrides,edge,approvedOutput] of cases){
  for(const [path,value] of [[overridesPath,overrides],[statePath,edge]]){
   if(value===null){await unlink(path).catch(e=>{if(e.code!=="ENOENT")throw e;});}
   else await writeFile(path,JSON.stringify(value),{mode:0o600});
  }
  const config=await loadSmartEdgeConfig(secure);
  if(config.targetsPath!==overridesPath)throw Error("incorrect Node source path");
  const display={targetsPath:"/fixture/smart-edge-targets.json",state:{},targets:config.targets.map(t=>({...Object.fromEntries(targetKeys.map(k=>[k,t[k]])),specialRoutes:t.specialRoutes.map(r=>({sni:r.sni,backend:r.backend}))}))};
  for(const k of stateKeys)if(config.state[k]!==undefined)display.state[k]=config.state[k];
  if(JSON.stringify(display).includes(secret))throw Error("display exposed synthetic secret");
  out.push({id,secure,overrides,edge,approvedOutput,display,capabilities:serviceTargetCapabilities(config)});
 }
}finally{await rm(root,{recursive:true,force:true});}
process.stdout.write(JSON.stringify(out,null,2)+"\n");
