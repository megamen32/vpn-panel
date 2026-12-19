import test from "node:test";
import assert from "node:assert/strict";
import { sealStage, stageWindowsSmartDns } from "../src/windows-smart-dns-protected-stage.js";

test("receipt commits last; a mismatched readback discards owned stage",async()=>{
  for (const bad of [false,true]) {
    const events:string[]=[];
    const data=new Map<string,Buffer>();
    const run=sealStage({"worker.ps1":Buffer.from("fixture")},Buffer.from("receipt"),async()=>({
      async write(name,bytes){events.push(name);data.set(name,bytes);},
      async read(name){return bad ? Buffer.from("changed") : data.get(name)!;},
      async commit(){events.push("commit");},
      async discard(){events.push("discard");},
    }));
    if(bad) await assert.rejects(run,/readback/); else await run;
    assert.deepEqual(events,bad ? ["worker.ps1","discard"] : ["worker.ps1","receipt.json","commit"]);
  }
});
test("wrong vendor bytes cannot acquire a protected stage",async()=>{
  await assert.rejects(stageWindowsSmartDns("arm64",{singBox:Buffer.from("fake"),python:Buffer.from("fake")},
    async()=>{throw Error("must not acquire stage");}),/archive digest/);
});

test("offline directory publishes receipt only on commit and preserves existing destination", async()=>{
  const {mkdtemp, readdir, readFile, rm}=await import("node:fs/promises");
  const {tmpdir}=await import("node:os");
  const {join}=await import("node:path");
  const {offlineWindowsDnsStage}=await import("../src/windows-smart-dns-offline-stage.js");
  const root=await mkdtemp(join(tmpdir(),"bez-offline-dns-"));
  const out=join(root,"candidate");
  try {
    const stage=await offlineWindowsDnsStage(out)();
    await stage.write("worker.ps1",Buffer.from("fixture"));
    await stage.write("receipt.json",Buffer.from("fixture-receipt"));
    assert.deepEqual((await readdir(out)).sort(),[".pending-receipt","worker.ps1"]);
    await stage.commit();
    assert.equal(await readFile(join(out,"receipt.json"),"utf8"),"fixture-receipt");
    await assert.rejects(offlineWindowsDnsStage(out)(),/EEXIST/);
    const failed=join(root,"failed");
    const broken=await offlineWindowsDnsStage(failed)();
    await assert.rejects(broken.write("../escape",Buffer.from("bad")),/invalid/);
    await broken.discard();
    assert.deepEqual(await readdir(root),["candidate"]);
  } finally {await rm(root,{recursive:true,force:true});}
});
