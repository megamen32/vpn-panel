#!/usr/bin/env node
import assert from "node:assert/strict";
import {mkdtemp,mkdir,readFile,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {spawnSync} from "node:child_process";
import {fileURLToPath,pathToFileURL} from "node:url";
import {windowsInstallerSource,carriesIcon} from "./build-desktop-installers.mjs";

// Compile the actual generator against tiny local files before expensive native
// builds. The resulting fixture is never executed or used as a release artifact.
const applicationIcon=fileURLToPath(new URL("../rust/bez-autoheal/assets/icon/app.ico",import.meta.url));
export async function verifyWindowsInstallerCompiler(makensis){
 const root=await mkdtemp(path.join(tmpdir(),"bez-nsis space Ω $TEMP $$-"));
 const cases=[];
 try{
  const names=["bez.exe","bez-tray.exe","bez-native-xray.exe","bez-native-dns.exe","runtime-manifest.json","xray.exe","geoip.dat","geosite.dat","sing-box.exe","engine-manifest.json","third-party-notices.txt","LICENSE.sing-box.txt","LICENSE.Xray.txt"];
  const folders=["native space Ω $0 $$"];
  // Quotes are valid POSIX filename bytes, but Windows rejects them before NSIS.
  if(process.platform!=="win32")folders.push('native "quoted" Ω $0 $$');
  for(const folder of folders){
   const work=path.join(root,folder),payload=path.join(work,"payload");
   await mkdir(payload,{recursive:true});
   const script=path.join(work,"setup.ps1"),core=path.join(work,"core.ps1");
   const artifact=path.join(work,"output Ω $TEMP $$.exe"),input=path.join(work,"setup.nsi");
   await writeFile(script,"# compiler fixture only\n");
   await writeFile(core,"# compiler fixture only\n");
   for(const name of names)await writeFile(path.join(payload,name),Buffer.from("fixture "+name+"\u0000\u00ff"));
   await writeFile(input,windowsInstallerSource({artifact,script,core,payload,icon:applicationIcon,includeLicense:true}));
   // Reproduce a Windows ANSI fallback even on UTF-8 development hosts.
   // The generated source BOM must override it without changing literal paths.
   const flag=process.platform==="win32"?"/":"-";
   const args=[flag+"V2",flag+"INPUTCHARSET","CP1252",input];
   const compile=()=>spawnSync(makensis,args,{encoding:"utf8",timeout:20000,maxBuffer:1024*1024});
   const result=compile();
   assert.equal(result.error,undefined,String(result.error));
   assert.equal(result.status,0,result.stdout+result.stderr);
   const bytes=await readFile(artifact);
   assert.equal(bytes.subarray(0,2).toString("ascii"),"MZ","exact output path must contain an installer");
   assert.ok(bytes.length>2,"compiler output is empty");
   assert.ok(carriesIcon(bytes,await readFile(applicationIcon)),"the installer has no application icon");
   // A missing source must fail compilation, not silently produce a partial package.
   await rm(script);await rm(artifact);
   const missing=compile();
   assert.equal(missing.error,undefined,String(missing.error));
   assert.notEqual(missing.status,0,"missing setup.ps1 was silently accepted");
   assert.match(missing.stdout+missing.stderr,/setup\.ps1[\s\S]*no files found/i);
   cases.push({quotedPath:folder.includes('"'),compiled:true,exactOutputPath:true,embeddedFiles:names.length+2,missingSourceRejected:true});
  }
  return {schema:"bez.windows.nsis.compiler-boundary.v1",hostPlatform:process.platform,inputCharsetFallback:"CP1252",fixtureOnly:true,installerExecuted:false,cases};
 }finally{await rm(root,{recursive:true,force:true})}
}

if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
 verifyWindowsInstallerCompiler(process.argv[2]||process.env.MAKENSIS||"makensis")
  .then(result=>process.stdout.write(JSON.stringify(result)+"\n"))
  .catch(error=>{process.stderr.write(String(error.stack||error)+"\n");process.exitCode=1;});
}
