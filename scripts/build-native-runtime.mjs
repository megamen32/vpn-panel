#!/usr/bin/env node
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {readFile,writeFile,mkdir,copyFile,chmod,rename,rm,open,lstat} from "node:fs/promises";
import {createHash} from "node:crypto";
import path from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const run=promisify(execFile);
const sourceRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
export const components=["bez","bez-tray","bez-native-xray","bez-native-dns"];
// The names in the manifest stay the ones that clients of 1.4 know; on the disk
// and among the processes the programs carry the name of BezVPN.
export const programNames={"bez":"bezvpn","bez-tray":"bezvpn-tray","bez-native-xray":"bezvpn-engine","bez-native-dns":"bezvpn-dns"};
export const rootComponents=["bez-native-xray","bez-native-dns"];
const workspace="rust/bez-autoheal";
// Modules of the decision core that only the unprivileged agent uses. A change
// there must not ask for the administrator password.
export const agentOnlyCore=["control","journal","probe_plan","route_choice","route_gain","selector"];
// Every source the root executables are compiled from. The UI module and the
// tests of bez-platform are not linked into them.
export const rootInputs=[
 `${workspace}/Cargo.lock`,`${workspace}/Cargo.toml`,`${workspace}/rust-toolchain.toml`,
 `${workspace}/crates/bez-agent/Cargo.toml`,`${workspace}/crates/bez-agent/build.rs`,
 `${workspace}/crates/bez-agent/src/bin/bez-native-xray.rs`,`${workspace}/crates/bez-agent/src/bin/native_xray`,
 `${workspace}/crates/bez-agent/src/bin/bez-native-dns.rs`,`${workspace}/crates/bez-agent/src/bin/native_dns`,
 `${workspace}/crates/bez-platform`,"config/infrastructure.example.json",
 `:(exclude)${workspace}/crates/bez-platform/src/ui`,`:(exclude)${workspace}/crates/bez-platform/tests`,
 `${workspace}/crates/bez-core`,`:(exclude)${workspace}/crates/bez-core/tests`,
 ...agentOnlyCore.flatMap(name=>[name,name+"_tests"]).map(name=>`:(exclude)${workspace}/crates/bez-core/src/${name}.rs`),
 `${workspace}/crates/bez-domain/Cargo.toml`,`${workspace}/crates/bez-domain/src/lib.rs`,
];
const targets={"macos-arm64":"aarch64-apple-darwin","macos-x64":"x86_64-apple-darwin","linux-x64":"x86_64-unknown-linux-gnu","linux-arm64":"aarch64-unknown-linux-gnu","windows-x64":"x86_64-pc-windows-msvc","windows-arm64":"aarch64-pc-windows-msvc"};
export function parseArgs(args){
 const result={root:sourceRoot};
 const keys={"--root":"root","--out":"out","--commit":"commit","--platform":"platform","--cargo-target-dir":"targetDir","--rust-target":"rustTarget","--root-components-from":"rootFrom"};
 for(let i=0;i<args.length;i++){const key=keys[args[i]];if(!key||!args[i+1])throw Error("Unknown or incomplete native build option");result[key]=args[++i];}
 if(!result.out||!/^[0-9a-f]{40}$/.test(result.commit||"")||!Object.hasOwn(targets,result.platform))throw Error("Native build requires --out DIR --commit SHA --platform PLATFORM");
 return result;
}
export function artifactFilename(platform, name) {
 if(!components.includes(name)||!Object.hasOwn(targets,platform))throw Error("Unknown native runtime artifact/platform");
 return programNames[name]+(platform.startsWith("windows-")?".exe":"");
}
export function rustTarget(platform, requested) {
 const expected=Object.hasOwn(targets,platform)?targets[platform]:null;
 const alternate=platform==="windows-x64"?"x86_64-pc-windows-gnu":null;
 if(!expected||requested&&requested!==expected&&requested!==alternate)throw Error("Rust target does not match native runtime platform");
 return requested||expected;
}
export async function verifyRuntimeFiles(directory,{commit,platform,version}={}) {
 if(!(await lstat(directory)).isDirectory())throw Error("Native runtime directory must be regular");
 const manifestPath=path.join(directory,"runtime-manifest.json");
 const meta=await lstat(manifestPath);
 if(!meta.isFile()||meta.size>16384)throw Error("Invalid runtime manifest file");
 const manifest=JSON.parse(await readFile(manifestPath,"utf8"));
 if(Object.keys(manifest).sort().join()!==["schema","sourceCommit","version","platform","artifacts"].sort().join()
   ||manifest.schema!=="bez.runtime.v1"||!/^[0-9a-f]{40}$/.test(manifest.sourceCommit||"")
   ||!/^\d{1,10}\.\d{1,10}\.\d{1,10}$/.test(manifest.version||"")||!Object.hasOwn(targets,manifest.platform)
   ||commit&&manifest.sourceCommit!==commit||platform&&manifest.platform!==platform||version&&manifest.version!==version
   ||!manifest.artifacts||Object.keys(manifest.artifacts).sort().join()!==[...components].sort().join())throw Error("Native runtime manifest contract/identity mismatch");
 for(const name of components){
  const expected=manifest.artifacts[name],file=path.join(directory,artifactFilename(manifest.platform,name)),stat=await lstat(file);
  if(!expected||Object.keys(expected).sort().join()!=="bytes,sha256"||!stat.isFile()
    ||!Number.isInteger(expected.bytes)||expected.bytes<=0||expected.bytes>128*1024*1024||stat.size!==expected.bytes
    ||!/^[0-9a-f]{64}$/.test(expected.sha256||"")||await sha256(file)!==expected.sha256)throw Error("Native runtime artifact verification failed: "+name);
 }
 return manifest;
}
async function sha256(file){return createHash("sha256").update(await readFile(file)).digest("hex");}
// Root executables of an installed Bez package, reused when none of their
// sources changed. macOS stamps every build with a new linker UUID, so a
// recompiled root executable never matches the package byte for byte, and the
// client would ask for the administrator password on every update.
export async function pinnedRootArtifacts({root=sourceRoot,commit,platform,from,diff=defaultDiff}){
 const manifest=await verifyRuntimeFiles(path.resolve(from),{platform});
 const changed=(await diff(root,manifest.sourceCommit,commit,rootInputs)).trim();
 if(changed)throw Error("Root components changed since "+manifest.sourceCommit+"; ship the Bez package instead:\n"+changed);
 return Object.fromEntries(rootComponents.map(name=>[name,{file:path.join(path.resolve(from),artifactFilename(platform,name)),...manifest.artifacts[name]}]));
}
async function defaultDiff(root,from,to,paths){return (await run("git",["diff","--name-only",from,to,"--",...paths],{cwd:root})).stdout;}
// Only this build's staging directory may be removed. On Windows closed
// handles can still be transiently busy; Node retries boundedly for recursive
// rm. Cleanup failure must never replace a failed verify/rename receipt.
export async function withRuntimeStage(stage,work,{remove=rm,reportCleanupError=error=>{
 console.error("Native runtime stage cleanup failed after the build failed: "+(error?.code||"unknown error"));
}}={}){
 let attemptedCleanup=false;
 const clean=()=>{
  attemptedCleanup=true;
  return remove(stage,{recursive:true,force:true,maxRetries:4,retryDelay:150});
 };
 try{return await work(clean);}
 catch(error){
  if(!attemptedCleanup){
   try{await clean();}
   catch(cleanupError){try{reportCleanupError(cleanupError);}catch{/* preserve the primary failure */}}
  }
  throw error;
 }
}
// Keep the exact child failure and its stderr while identifying the step.
export async function runNativeProbe(phase, probe) {
 try { return await probe(); }
 catch (cause) {
  const error=new Error("Native runtime "+phase+" failed: "+(cause?.message??String(cause)),{cause});
  if(cause?.stderr)error.stderr=cause.stderr;
  throw error;
 }
}
export async function buildRuntime({root=sourceRoot,out,commit,platform,targetDir,rustTarget:requestedTarget,rootFrom}){
 root=path.resolve(root);out=path.resolve(out);
 const exact=async()=>{
  const head=(await run("git",["rev-parse","HEAD"],{cwd:root})).stdout.trim();
  if(head!==commit)throw Error("Native release requires exact source commit: HEAD differs");
  const dirty=(await run("git",["status","--porcelain"],{cwd:root})).stdout.trim();
  if(dirty)throw Error(`Native release requires clean source: ${JSON.stringify(dirty.split("\n").slice(0,12).map(line=>line.slice(0,250)))}`);
 };
 await exact();
 const versionSource=await readFile(path.join(root,"src/bez-version.ts"),"utf8");
 const version=versionSource.match(/BEZ_CLIENT_VERSION\s*=\s*["']([0-9]+\.[0-9]+\.[0-9]+)["']/)?.[1];
 if(!version)throw Error("Canonical Bez release version missing");
 const pinned=rootFrom?await pinnedRootArtifacts({root,commit,platform,from:rootFrom}):{};
 const target=rustTarget(platform,requestedTarget),cargoTarget=path.resolve(targetDir||path.join(out,".cargo"));
 await mkdir(cargoTarget,{recursive:true});
 await run("cargo",["build","--offline","--locked","--release","--target",target,"--target-dir",cargoTarget,"-p","bez-agent"],{
  cwd:path.join(root,"rust/bez-autoheal"),timeout:900000,maxBuffer:8*1024*1024,
  env:{...process.env,BEZ_RELEASE_VERSION:version,BEZ_SOURCE_COMMIT:commit,MACOSX_DEPLOYMENT_TARGET:"12.0"},
 });
 await exact();
 const directory=path.join(out,platform,commit),stage=path.join(out,platform,".stage-"+commit+"-"+process.pid);
 await mkdir(stage,{recursive:true,mode:0o700});
 return withRuntimeStage(stage,async cleanStage=>{
  const artifacts={};
  for(const name of components){
   const source=pinned[name]?.file??path.join(cargoTarget,target,"release",artifactFilename(platform,name));
   const destination=path.join(stage,artifactFilename(platform,name));
   await copyFile(source,destination);await chmod(destination,0o755);
   const handle=await open(destination,"r+");try{await handle.sync();}finally{await handle.close();}
   const bytes=await readFile(destination);artifacts[name]={sha256:createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length};
   if(pinned[name]&&(pinned[name].sha256!==artifacts[name].sha256||pinned[name].bytes!==artifacts[name].bytes))throw Error("Pinned root component changed while copying: "+name);
  }
  const manifest={schema:"bez.runtime.v1",sourceCommit:commit,version,platform,artifacts};
  await writeFile(path.join(stage,"runtime-manifest.json"),JSON.stringify(manifest,null,2)+"\n",{mode:0o600});
  if((process.platform==="darwin"&&platform==="macos-"+(process.arch==="arm64"?"arm64":"x64"))||
     (process.platform==="linux"&&platform==="linux-"+(process.arch==="arm64"?"arm64":"x64"))||
     (process.platform==="win32"&&platform==="windows-"+(process.arch==="arm64"?"arm64":"x64"))){
   const identity=await runNativeProbe("identity probe",async()=>JSON.parse((await run(path.join(stage,artifactFilename(platform,"bez")),["runtime","identity","--json"],{timeout:10000})).stdout));
   if(identity.sourceCommit!==commit||identity.version!==version||identity.platform!==platform)throw Error("Compiled executable differs from native release receipt");
   await runNativeProbe("manifest verification",()=>run(path.join(stage,artifactFilename(platform,"bez")),["runtime","verify",stage],{timeout:10000}));
  }
  try{
   const existing=JSON.parse(await readFile(path.join(directory,"runtime-manifest.json"),"utf8"));
   if(JSON.stringify(existing)!==JSON.stringify(manifest))throw Error("Immutable native release already exists with different binaries");
   for(const name of components){if(await sha256(path.join(directory,artifactFilename(platform,name)))!==artifacts[name].sha256)throw Error("Existing native release was changed");}
   await cleanStage();
  }catch(error){
   if(error.code!=="ENOENT")throw error;
   await runNativeProbe("atomic publication",()=>rename(stage,directory));
  }
  await verifyRuntimeFiles(directory,{commit,platform,version});
  return {directory,...manifest};
 });
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{console.log(JSON.stringify(await buildRuntime(parseArgs(process.argv.slice(2))),null,2));}
 catch(error){console.error(error.message);if(error.stderr)console.error(error.stderr);process.exitCode=1;}
}
