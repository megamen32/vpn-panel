#!/usr/bin/env node
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {readFile,writeFile,mkdir,copyFile,chmod,rename,rm,open} from "node:fs/promises";
import {createHash} from "node:crypto";
import path from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const run=promisify(execFile);
const sourceRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
const components=["bez","bez-tray","bez-native-xray","bez-native-dns"];
const targets={"macos-arm64":"aarch64-apple-darwin","macos-x64":"x86_64-apple-darwin","linux-x64":"x86_64-unknown-linux-gnu","linux-arm64":"aarch64-unknown-linux-gnu","windows-x64":"x86_64-pc-windows-msvc","windows-arm64":"aarch64-pc-windows-msvc"};
export function parseArgs(args){
 const result={root:sourceRoot};
 const keys={"--root":"root","--out":"out","--commit":"commit","--platform":"platform","--cargo-target-dir":"targetDir"};
 for(let i=0;i<args.length;i++){const key=keys[args[i]];if(!key||!args[i+1])throw Error("Unknown or incomplete native build option");result[key]=args[++i];}
 if(!result.out||!/^[0-9a-f]{40}$/.test(result.commit||"")||!targets[result.platform])throw Error("Native build requires --out DIR --commit SHA --platform PLATFORM");
 return result;
}
async function sha256(file){return createHash("sha256").update(await readFile(file)).digest("hex");}
export async function buildRuntime({root=sourceRoot,out,commit,platform,targetDir}){
 root=path.resolve(root);out=path.resolve(out);
 const exact=async()=>{const head=(await run("git",["rev-parse","HEAD"],{cwd:root})).stdout.trim();const dirty=(await run("git",["status","--porcelain"],{cwd:root})).stdout.trim();if(head!==commit||dirty)throw Error("Native release requires clean exact source commit");};
 await exact();
 const versionSource=await readFile(path.join(root,"src/bez-version.ts"),"utf8");
 const version=versionSource.match(/BEZ_CLIENT_VERSION\s*=\s*["']([0-9]+\.[0-9]+\.[0-9]+)["']/)?.[1];
 if(!version)throw Error("Canonical Bez release version missing");
 const target=targets[platform],cargoTarget=path.resolve(targetDir||path.join(out,".cargo"));
 await mkdir(cargoTarget,{recursive:true});
 await run("cargo",["build","--offline","--locked","--release","--target",target,"--target-dir",cargoTarget,"-p","bez-agent"],{
  cwd:path.join(root,"rust/bez-autoheal"),timeout:900000,maxBuffer:8*1024*1024,
  env:{...process.env,BEZ_RELEASE_VERSION:version,BEZ_SOURCE_COMMIT:commit,MACOSX_DEPLOYMENT_TARGET:"12.0"},
 });
 await exact();
 const directory=path.join(out,platform,commit),stage=path.join(out,platform,".stage-"+commit+"-"+process.pid);
 await mkdir(stage,{recursive:true,mode:0o700});
 let published=false;
 try{
  const artifacts={};
  for(const name of components){
   const source=path.join(cargoTarget,target,"release",name+(platform.startsWith("windows")?".exe":""));
   const destination=path.join(stage,name);
   await copyFile(source,destination);await chmod(destination,0o755);
   const handle=await open(destination,"r");try{await handle.sync();}finally{await handle.close();}
   const bytes=await readFile(destination);artifacts[name]={sha256:createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length};
  }
  const manifest={schema:"bez.runtime.v1",sourceCommit:commit,version,platform,artifacts};
  await writeFile(path.join(stage,"runtime-manifest.json"),JSON.stringify(manifest,null,2)+"\n",{mode:0o600});
  if((process.platform==="darwin"&&platform==="macos-"+(process.arch==="arm64"?"arm64":"x64"))||
     (process.platform==="linux"&&platform==="linux-"+(process.arch==="arm64"?"arm64":"x64"))){
   const identity=JSON.parse((await run(path.join(stage,"bez"),["runtime","identity","--json"],{timeout:10000})).stdout);
   if(identity.sourceCommit!==commit||identity.version!==version||identity.platform!==platform)throw Error("Compiled executable differs from native release receipt");
   await run(path.join(stage,"bez"),["runtime","verify",stage],{timeout:10000});
  }
  try{
   const existing=JSON.parse(await readFile(path.join(directory,"runtime-manifest.json"),"utf8"));
   if(JSON.stringify(existing)!==JSON.stringify(manifest))throw Error("Immutable native release already exists with different binaries");
   for(const name of components){if(await sha256(path.join(directory,name))!==artifacts[name].sha256)throw Error("Existing native release was changed");}
   await rm(stage,{recursive:true});published=true;
  }catch(error){
   if(error.code!=="ENOENT")throw error;
   await rename(stage,directory);published=true;
  }
  return {directory,...manifest};
 }finally{if(!published)await rm(stage,{recursive:true,force:true});}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{console.log(JSON.stringify(await buildRuntime(parseArgs(process.argv.slice(2))),null,2));}
 catch(error){console.error(error.message);if(error.stderr)console.error(error.stderr);process.exitCode=1;}
}
