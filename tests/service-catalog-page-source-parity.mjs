import {BEZ_CONTROL_DIRECT_CIDRS} from "../src/routing-rules.ts";
import {loadRestrictedServicesCatalog} from "../src/restricted-services.ts";
import {mkdtemp,readFile,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {spawnSync} from "node:child_process";
import assert from "node:assert/strict";
const binary=process.argv[2];if(!binary)throw Error("exact native binary required");
const oracle=JSON.parse(await readFile("rust/bez-panel-server/tests/fixtures/catalog-admin-display/legacy-oracle.json","utf8"));
const fixture=oracle.find(c=>c.id==="override-replace");
const root=await mkdtemp(join(tmpdir(),"bez-page-source-"));
const run=(args,input)=>spawnSync(binary,args,{input:input&&JSON.stringify(input),encoding:"utf8",timeout:10000});
const put=async(name,value)=>{const path=join(root,name);await writeFile(path,JSON.stringify(value),{mode:0o600});return path;};
try{
 const infrastructure=JSON.parse(await readFile("config/infrastructure.example.json","utf8"));
 const restricted={schemaVersion:1,updatedAt:"2026-01-01",description:"fixture",lanEdgeIp:"203.0.113.8",lanDnsServer:"192.0.2.1",
   publicEdges:[{id:"fixture",label:"Fixture edge",ip:"203.0.113.9"}],lanProxies:[{id:"proxy",label:"Fixture proxy",url:"http://proxy.example.test:8080"}],
   sources:[{id:"source",repository:"fixture/repo",homepage:"https://example.test",role:"evidence-only",refreshHours:24,feeds:[{id:"feed",repository:"fixture/repo",url:"https://example.test/feed"}]}],
   services:[{id:"fixture",label:"Fixture",probeUrl:"https://example.test/health",route:"proxy",restriction:"fixture",domains:["example.test"]}]};
 const selections={schemaVersion:2,mode:"external-bootstrap",
   infrastructure:await put("infra.json",infrastructure),secure:await put("secure.json",fixture.secure),
   overrides:await put("targets.json",fixture.overrides),edgeState:await put("edge.json",fixture.edge),
   restrictedCatalog:await put("restricted.json",restricted),draft:join(root,"draft.json"),
   adminDisplayOutput:await put("approved-display.json",{output:fixture.approvedOutput})};
 const manifest=await put("manifest.json",{schemaVersion:1,generation:"generation.json"});
 const captured=run(["--capture-catalog-sources"],selections);
 assert.equal(captured.status,0,captured.stderr);
 assert.ok(!captured.stdout.includes("SYNTHETIC-NEVER-EXPORT"));
 const source=await put("source.json",JSON.parse(captured.stdout));
 const published=run(["--publish-catalog-sources",manifest,source]);
 assert.equal(published.status,0,published.stderr);
 const generation=JSON.parse(await readFile(join(root,"generation.json"),"utf8"));
 assert.equal(generation.schemaVersion,2);
 assert.deepEqual(generation.adminDisplay.smartEdge,{...fixture.display,targetsPath:selections.overrides});
 assert.deepEqual(generation.targetCapabilities,fixture.capabilities);
 assert.deepEqual(generation.adminDisplay.restrictedCatalog.sources[0].href,"https://example.test/");
 const effectiveRestricted=await loadRestrictedServicesCatalog(selections.restrictedCatalog);
 assert.deepEqual(generation.adminDisplay.restrictedCatalog.publicEdges,effectiveRestricted.publicEdges);
 assert.deepEqual(generation.adminDisplay.restrictedCatalog.services,restricted.services);
 assert.deepEqual(generation.adminDisplay.controlDirectCidrs,BEZ_CONTROL_DIRECT_CIDRS);
 assert.ok(!JSON.stringify(generation).includes("SYNTHETIC-NEVER-EXPORT"));
 const before=JSON.stringify(generation);
 const unapproved={...selections,adminDisplayOutput:null};
 assert.notEqual(run(["--capture-catalog-sources"],unapproved).status,0);
 await writeFile(selections.adminDisplayOutput,JSON.stringify({output:"changed"}),{mode:0o600});
 assert.notEqual(run(["--publish-catalog-sources",manifest,source]).status,0);
 assert.equal(JSON.stringify(JSON.parse(await readFile(join(root,"generation.json"),"utf8"))),before);
 console.log("admin display source: same generation, exact Node target whitelist, approved output, restricted view and stale digest gate passed");
}finally{await rm(root,{recursive:true,force:true});}
