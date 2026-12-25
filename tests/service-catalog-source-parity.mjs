// Node authority oracle + native source publication, all inputs synthetic.
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, readFile, chmod, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";

const binary=process.argv[2];
assert.ok(binary,"pass exact native panel binary");
const root=await mkdtemp(join(tmpdir(),"bez-catalog-source-oracle-"));
const write=async(path,value)=>{await writeFile(path,JSON.stringify(value),{mode:0o600});await chmod(path,0o600);};
const hash=bytes=>createHash("sha256").update(bytes).digest("hex");
async function descriptor(path) {
  try { return {path,sha256:hash(await readFile(path))}; }
  catch(error) { if(error.code==="ENOENT")return {path,sha256:null};throw error; }
}
const infra=JSON.parse(await readFile(new URL("../config/infrastructure.example.json",import.meta.url),"utf8"));
infra.vpsRegistry.find(row=>row.id==="vusa").aliases.push("fixture-usa-alias");
infra.privateMarker="SYNTHETIC NEVER PUBLISH";
const infrastructure=join(root,"infrastructure.json");
await write(infrastructure,infra);
process.env.VPN_PANEL_INFRA_CONFIG=infrastructure;
const {loadSmartEdgeConfig,serviceTargetCapabilities}=await import("../src/smart-edge-config.ts");
const {loadSecureConfig}=await import("../src/secure-config.ts");
const {loadRestrictedServicesCatalog}=await import("../src/restricted-services.ts");
const restricted={
 schemaVersion:1,updatedAt:"2024-02-29",description:"fixture",
 sources:[{id:"fixture",repository:"fixture/repo",homepage:"https://example.test",role:"evidence-only",
    refreshHours:1,feeds:[{id:"feed",repository:"fixture/repo",url:"https://example.test/feed"}]}],
 lanEdgeIp:"203.0.113.1",publicEdges:[{id:"fixture",label:"Fixture",ip:"203.0.113.2"}],
 lanProxies:[{id:"fixture-lan",label:"Fixture",url:"http://example.test:80"}],
 services:[{id:"fixture",label:"Fixture",probeUrl:"https://example.test/health",route:"proxy",
   restriction:"fixture",domains:["example.test"]}]
};
const vps=(id,host="fixture-host.invalid",label="Fixture")=>({id,host,label,password:"SYNTHETIC NEVER PUBLISH"});
const custom=(id,capabilities)=>({id,sshHost:"fixture.invalid",publicIp:"203.0.113.10",capabilities});
const draft={schemaVersion:2,updatedAt:"2026-07-20T13:02:50.000Z",description:"draft fixture",
 services:[{id:"fixture",label:"Fixture",domains:[{match:"suffix",value:"example.test"}],workIn:"both",routeTo:{kind:"direct"}}]};
const cases=[
 {name:"defaults",secure:{nodes:[]}},
 {name:"presets and unknown",secure:{nodes:[],vps_list:[vps("fixture-usa-alias"),vps("zz-unknown")]},
  overrides:{targets:[custom("vpn2",{publicDnsEdge:false,lanEgress:true,lanBalancerTag:"fixture-lan"})]},
  edgeState:{activeEdgeId:"unknown",lastActionOutput:"SYNTHETIC NEVER PUBLISH"},draft},
 {name:"override replacement and ordering",secure:{nodes:[],vps_list:[vps("vpn2"),vps("vpn2")]},
  overrides:[custom("vpn2"),custom("a-2",{publicDnsEdge:true,lanEgress:false}),custom("a-10",{publicDnsEdge:false,lanEgress:false}),
    custom("a0",{publicDnsEdge:"true",lanEgress:true,lanBalancerTag:"fixture"}),custom("aa"),{id:"skip",sshHost:""}],
  edgeState:{activeEdgeId:"a-2"}},
 {name:"legacy vps bootstrap",secure:{nodes:[],vps:{host:"legacy-fixture.invalid",label:"Fixture",
    password:"SYNTHETIC NEVER PUBLISH"}}},
 {name:"empty override wrapper",secure:{nodes:[]},overrides:{targets:[]},edgeState:{activeEdgeId:"vusa"}},
];
const call=(manifest,sources)=>spawnSync(binary,["--publish-catalog-sources",manifest,sources],{encoding:"utf8"});
let checked=0;
try {
  for(const [index,c] of cases.entries()) {
    const dir=join(root,String(index));await mkdir(dir,{mode:0o700});
    const secure=join(dir,"secure.json"),overrides=join(dir,"overrides.json"),edgeState=join(dir,"edge.json"),
      restrictedPath=join(dir,"restricted.json"),draftPath=join(dir,"draft.json"),
      manifest=join(dir,"manifest.json"),sources=join(dir,"sources.json"),generation=join(dir,"generation.json");
    await write(secure,c.secure);await write(restrictedPath,restricted);
    if(c.overrides!==undefined)await write(overrides,c.overrides);
    if(c.edgeState!==undefined)await write(edgeState,c.edgeState);
    if(c.draft!==undefined)await write(draftPath,c.draft);
    process.env.VPN_PANEL_SMART_EDGE_TARGETS=overrides;process.env.VPN_PANEL_SMART_EDGE_STATE=edgeState;
    const sourceConfig=await loadSecureConfig(secure);
    // Existing server startup migrates a legacy singleton to an effective list.
    if(!sourceConfig.vps_list.length&&sourceConfig.vps.host){
      sourceConfig.vps_list.push({...sourceConfig.vps,
        id:sourceConfig.vps.host.replace(/[^a-zA-Z0-9-]/g,"-").toLowerCase(),label:sourceConfig.vps.label||"VPS"});
    }
    const edge=await loadSmartEdgeConfig(sourceConfig), legacy=await loadRestrictedServicesCatalog(restrictedPath);
    const expected={schemaVersion:1,draft:c.draft??null,edgeState:{activeEdgeId:edge.state.activeEdgeId},
      restrictedCatalog:{schemaVersion:legacy.schemaVersion,updatedAt:legacy.updatedAt,description:legacy.description,
        services:legacy.services},targetCapabilities:serviceTargetCapabilities(edge)};
    await write(manifest,{schemaVersion:1,generation:"generation.json"});
    const source={schemaVersion:1,mode:"external-bootstrap",infrastructure:await descriptor(infrastructure),
       secure:await descriptor(secure),overrides:await descriptor(overrides),edgeState:await descriptor(edgeState),
       restrictedCatalog:await descriptor(restrictedPath),draft:await descriptor(draftPath)};
    await write(sources,source);
    const result=call(manifest,sources);
    assert.equal(result.status,0,c.name+": "+result.stderr);
    const bytes=await readFile(generation);
    assert.deepEqual(JSON.parse(bytes),expected,c.name);
    assert.ok(!bytes.toString().includes("SYNTHETIC NEVER PUBLISH"));
    checked++;
    // protected raw file permissions and immutable digest fail closed.
    if(index===0) {
      await chmod(infrastructure,0o644);
      assert.notEqual(call(manifest,sources).status,0);
      await chmod(infrastructure,0o600);
      await chmod(secure,0o644);
      assert.notEqual(call(manifest,sources).status,0);
      await chmod(secure,0o600);
      const old=await readFile(secure);await write(secure,{nodes:[],vps_list:[vps("changed")]});
      assert.notEqual(call(manifest,sources).status,0);
      await writeFile(secure,old);
      await write(overrides,[]);
      assert.notEqual(call(manifest,sources).status,0);
      await rm(overrides);
      const external=join(dir,"elsewhere.json");await write(external,[]);
      await symlink(external,overrides);
      assert.notEqual(call(manifest,sources).status,0);
      await rm(overrides);
      assert.deepEqual(await readFile(generation),bytes);
      await chmod(sources,0o644);
      assert.notEqual(call(manifest,sources).status,0);
      await chmod(sources,0o600);
    }
    if(index===1) {
      // Refresh in native ownership is source-only and preserves the exact current draft.
      await write(manifest,{schemaVersion:2,generation:"generation.json",draftOwner:"native"});
      assert.notEqual(call(manifest,sources).status,0);
      await write(edgeState,{activeEdgeId:"vpn2",lastActionOutput:"SYNTHETIC NEVER PUBLISH"});
      await write(sources,{...source,mode:"native-refresh",draft:null,edgeState:await descriptor(edgeState)});
      assert.equal(call(manifest,sources).status,0);
      const refreshed=JSON.parse(await readFile(generation));
      assert.deepEqual(refreshed.draft,draft);
      assert.equal(refreshed.edgeState.activeEdgeId,"vpn2");
    }
  }
  console.log(`native catalog source oracle: ${checked} Node parity cases; protected paths/digest/absence/owner refresh passed`);
} finally { await rm(root,{recursive:true,force:true}); }
