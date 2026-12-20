import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFile,mkdtemp,mkdir,readdir,rm,writeFile,symlink} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {parseArgs} from "../scripts/build-desktop-installers.mjs";
import {copyMacosGoDnsCandidate,stageMacosGoDnsPackageCandidate} from "../scripts/desktop/macos-go-dns-package.mjs";

const sourceCommit = "a".repeat(40);
const name = "bez-smart-dns-go";
const digest = value => createHash("sha256").update(value).digest("hex");
function binary(arch,minimum=0xc0000){
 const bytes=Buffer.alloc(64);
 for(const [offset,value] of [[0,0xfeedfacf],[4,arch==="x64"?0x01000007:0x0100000c],
   [12,2],[16,1],[20,24],[32,0x32],[36,24],[40,1],[44,minimum]])bytes.writeUInt32LE(value,offset);
 return bytes;
}
function receipt(bytes,platform){
 return {schema:"bez.smart-dns-go.candidate.v1",sourceCommit,platform,goVersion:"go1.26.4",
   artifact:{name,bytes:bytes.length,sha256:digest(bytes)},runtimeAdmitted:false};
}
async function fixture(t){
 const scratch=await mkdtemp(join(tmpdir(),"bez-go-pkg-test-"));
 t.after(()=>rm(scratch,{force:true,recursive:true}));
 const stage=join(scratch,"stage"),runtime=join(scratch,"runtime");
 await mkdir(stage);await mkdir(runtime);
 return {stage,runtime};
}
async function stageFiles(stage,bytes,record){
 await writeFile(join(stage,name),bytes,{mode:0o700});
 await writeFile(join(stage,"candidate.json"),JSON.stringify(record),{mode:0o600});
}

test("package CLI leaves Go absent unless explicit macOS candidate opt-in",()=>{
 const args=["--platform","macos-x64","--out","/tmp/out","--commit",sourceCommit];
 assert.equal(parseArgs(args).macosGoDnsCandidate,false);
 assert.equal(parseArgs([...args,"--macos-go-dns-candidate"]).macosGoDnsCandidate,true);
 assert.throws(()=>parseArgs([...args,"--macos-go-dns-candidate","--macos-go-dns-candidate"]),/duplicate/i);
 assert.throws(()=>parseArgs(["--platform","windows-x64",...args.slice(2),"--macos-go-dns-candidate"]),/macOS/i);
});

for (const arch of ["x64","arm64"]){
 test("copies exact "+arch+" macOS 12 bytes and non-admitting receipt into native payload tree",async t=>{
  const paths=await fixture(t),bytes=binary(arch),platform="macos-"+arch;
  const record=receipt(bytes,platform);
  await stageFiles(paths.stage,bytes,record);
  assert.deepEqual(await copyMacosGoDnsCandidate({...paths,commit:sourceCommit,platform}),record);
  assert.deepEqual(await readFile(join(paths.runtime,name)),bytes);
  assert.deepEqual(JSON.parse(await readFile(join(paths.runtime,name+".candidate.json"),"utf8")),record);
 });
}

test("rejects foreign commit/hash/architecture/minimum/admission without copying anything",async t=>{
 const platform="macos-x64",bytes=binary("x64"),record=receipt(bytes,platform);
 for(const [payload,proof] of [
   [bytes,{...record,runtimeAdmitted:true}],
   [bytes,{...record,sourceCommit:"b".repeat(40)}],
   [bytes,{...record,artifact:{...record.artifact,sha256:"b".repeat(64)}}],
   [binary("arm64"),receipt(binary("arm64"),platform)],
   [binary("x64",0xd0000),receipt(binary("x64",0xd0000),platform)],
 ]){
  const paths=await fixture(t);
  await stageFiles(paths.stage,payload,proof);
  await assert.rejects(copyMacosGoDnsCandidate({...paths,commit:sourceCommit,platform}));
  assert.deepEqual(await readdir(paths.runtime),[]);
 }
});

test("rejects symlink stage files",async t=>{
 const paths=await fixture(t),platform="macos-x64",bytes=binary("x64");
 await stageFiles(paths.stage,bytes,receipt(bytes,platform));
 await rm(join(paths.stage,name));await symlink("candidate.json",join(paths.stage,name));
 await assert.rejects(copyMacosGoDnsCandidate({...paths,commit:sourceCommit,platform}));
 assert.deepEqual(await readdir(paths.runtime),[]);
});

test("calls the standard stage with exact package identity; removes scratch after verified copy",async t=>{
 const paths=await fixture(t),bytes=binary("arm64"),platform="macos-arm64";
 const root=paths.stage,work=paths.stage;
 const record=receipt(bytes,platform);
 const stage=async (executable,args)=>{
  assert.equal(executable,process.execPath);
  assert.deepEqual(args.slice(0,-1),[join(root,"scripts/stage-standalone-smart-dns-go.mjs"),
    "--commit",sourceCommit,"--platform",platform,"--out"]);
  await mkdir(args.at(-1));await stageFiles(args.at(-1),bytes,record);
 };
 assert.deepEqual(await stageMacosGoDnsPackageCandidate({...paths,root,work,commit:sourceCommit,platform},stage),record);
 assert.deepEqual(await readdir(work),[]);
 assert.deepEqual(await readFile(join(paths.runtime,name)),bytes);
});
