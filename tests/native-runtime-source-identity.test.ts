import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {execFileSync} from "node:child_process";
import {tmpdir} from "node:os";
import path from "node:path";
import {buildRuntime} from "../scripts/build-native-runtime.mjs";

test("exact native release preflight identifies HEAD mismatch and bounds dirty evidence", async()=>{
  const root=await mkdtemp(path.join(tmpdir(),"bez-source-preflight-"));
  const git=(...args:string[])=>execFileSync("git",args,{cwd:root,encoding:"utf8"}).trim();
  try {
    git("init","-q");
    await writeFile(path.join(root,"fixture.txt"),"fixture");
    git("add",".");
    git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture");
    const head=git("rev-parse","HEAD");
    const out=path.join(root,"never-published");
    await assert.rejects(buildRuntime({root,out,commit:"0".repeat(40),platform:"linux-x64"}),/HEAD differs/);
    for(let i=0;i<16;i++)await writeFile(path.join(root,"fixture-dirty-"+String(i).padStart(2,"0")),"x");
    await assert.rejects(buildRuntime({root,out,commit:head,platform:"linux-x64"}),(error:unknown)=>{
      assert.ok(error instanceof Error);
      assert.match(error.message,/requires clean source/);
      assert.match(error.message,/fixture-dirty-00/);
      assert.doesNotMatch(error.message,/fixture-dirty-15/);
      return true;
    });
  } finally {await rm(root,{recursive:true,force:true});}
});
