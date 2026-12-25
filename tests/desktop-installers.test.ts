import test from "node:test";
import assert from "node:assert/strict";
import {readdir,mkdtemp,writeFile,mkdir,readFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {existsSync} from "node:fs";
import {copyDesktopInstallers,installerPlatforms,releasePlatforms} from "../scripts/desktop-installer-artifacts.mjs";
import {parseArgs,renderTemplate,verifyFile,macosNativeComponentSource,windowsInstallerSource,windowsArchiveExtractionSource,carriesIcon,macosIconset,macosAppPlist} from "../scripts/build-desktop-installers.mjs";
const sha="a".repeat(40),version="1.3.0";
test("release staging CLI parses installer selection without starting a build",()=>{
 const noInstallers=spawnSync(process.execPath,[
  "scripts/stage-bez-release.mjs","--commit",sha,"--out","unused",
  "--installer-platforms","macos-arm64",
 ],{encoding:"utf8",timeout:10000});
 assert.equal(noInstallers.status,1,noInstallers.stdout+noInstallers.stderr);
 assert.match(noInstallers.stderr,/--installer-platforms requires --installers/);

 const withInstallers=spawnSync(process.execPath,[
  "scripts/stage-bez-release.mjs","--commit","main","--out","unused",
  "--installers","unused","--installer-platforms","macos-arm64,macos-x64",
 ],{encoding:"utf8",timeout:10000});
 assert.equal(withInstallers.status,1,withInstallers.stdout+withInstallers.stderr);
 assert.match(withInstallers.stderr,/Provide the full 40-character source commit/);
});
test("installer packaging requires HTTPS origin and pinned source",()=>{
 assert.throws(()=>parseArgs(["--platform","windows-x64","--out","out","--commit",sha,"--base-url","http://example.com"]));
 assert.throws(()=>parseArgs(["--platform","windows-x64","--out","out","--commit","main"]));
 assert.equal(renderTemplate("__BASE_URL__ __VERSION__", {BASE_URL:"https://fixture.invalid",VERSION:version}),"https://fixture.invalid 1.3.0");
});
test("all desktop packages are bound to exact release bytes and source before publication",async()=>{
 const root=await mkdtemp(path.join(tmpdir(),"bez-packages-"));const source=path.join(root,"source");const target=path.join(root,"target");
 try{
  await mkdir(path.join(source,version),{recursive:true});
  const platforms=["macos-arm64","macos-x64","windows-arm64","windows-x64"];
  for(const platform of platforms){
   const file="Bez-"+version+"-"+platform+(platform.startsWith("macos")?".pkg":".exe"),bytes=Buffer.from("fixture "+platform);
   await writeFile(path.join(source,version,file),bytes);
   await writeFile(path.join(source,version,file+".json"),JSON.stringify({schema:"bez.desktop.installer.v1",sourceCommit:sha,platform,version,file,size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),signing:"unsigned"}));
  }
  assert.deepEqual(await copyDesktopInstallers(source,target,{commit:sha,version}),platforms.sort());
  await assert.rejects(copyDesktopInstallers(source,path.join(root,"wrong-source"),{commit:"b".repeat(40),version}),/source receipt/);
  const windows=path.join(source,version,"Bez-1.3.0-windows-x64.exe");await writeFile(windows,"tampered");
  await assert.rejects(copyDesktopInstallers(source,path.join(root,"tampered"),{commit:sha,version}),/hash mismatch/);
  await assert.rejects(verifyFile(windows,"0".repeat(64)),/SHA-256 mismatch/);
 }finally{await rm(root,{recursive:true,force:true})}
});
test("a release can publish an explicit subset of desktop packages",async()=>{
 assert.equal(installerPlatforms(undefined),undefined);
 assert.deepEqual(releasePlatforms("1.4.5"),["macos-arm64","macos-x64","windows-arm64","windows-x64"]);
 assert.deepEqual(releasePlatforms("1.5.0").slice(4),["linux-arm64","linux-x64"]);
 assert.deepEqual(installerPlatforms("macos-x64, macos-arm64"),["macos-arm64","macos-x64"]);
 assert.throws(()=>installerPlatforms(""),/platform/);
 assert.throws(()=>installerPlatforms("macos-arm64,linux-x86"),/platform/);
 assert.throws(()=>installerPlatforms("macos-arm64,macos-arm64"),/platform/);
 const root=await mkdtemp(path.join(tmpdir(),"bez-packages-subset-"));const source=path.join(root,"source");
 try{
  await mkdir(path.join(source,version),{recursive:true});
  for(const platform of ["macos-arm64","macos-x64"]){
   const file="Bez-"+version+"-"+platform+".pkg",bytes=Buffer.from(platform);
   await writeFile(path.join(source,version,file),bytes);
   await writeFile(path.join(source,version,file+".json"),JSON.stringify({schema:"bez.desktop.installer.v1",sourceCommit:sha,platform,version,file,size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),signing:"unsigned"}));
  }
  const target=path.join(root,"target"),platforms=installerPlatforms("macos-arm64,macos-x64");
  assert.deepEqual(await copyDesktopInstallers(source,target,{commit:sha,version,platforms}),platforms);
  assert.deepEqual((await readdir(path.join(target,"desktop-installers",version))).sort(),["Bez-1.3.0-macos-arm64.pkg","Bez-1.3.0-macos-arm64.pkg.json","Bez-1.3.0-macos-x64.pkg","Bez-1.3.0-macos-x64.pkg.json"]);
  await assert.rejects(copyDesktopInstallers(source,path.join(root,"all"),{commit:sha,version}),/All desktop/);
  const incomplete=installerPlatforms("macos-x64,windows-x64");
  await assert.rejects(copyDesktopInstallers(source,path.join(root,"mixed"),{commit:sha,version,platforms:incomplete}),/Every requested/);
 }finally{await rm(root,{recursive:true,force:true})}
});

test("Windows setup form parses as PowerShell without executing setup", {skip:!process.env.BEZ_PWSH && process.platform!=="win32"},async()=>{
 const dir=await mkdtemp(path.join(tmpdir(),"bez-setup-parser-"));
 try{
  const harness=path.join(dir,"parse.ps1");
  await writeFile(harness, "param([string]$Source)\n$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors);if($errors.Count){$errors|ForEach-Object {$_.Message};exit 1}");
  for(const file of ["scripts/desktop/bez-setup.ps1.in","scripts/desktop/bez-native-install.ps1"]){
   const result=spawnSync(process.env.BEZ_PWSH||"powershell.exe",["-NoLogo","-NoProfile","-NonInteractive","-File",harness,path.resolve(file)],{encoding:"utf8",timeout:10000});
   assert.equal(result.status,0,file+"\n"+result.stdout+result.stderr);
  }
 }finally{await rm(dir,{recursive:true,force:true})}
});

import {bezMacInstallerScript} from "../src/macos-installer.js";
import {macNetworkTool} from "../src/macos-network-services.js";
import {macosSmartDnsPreferences} from "../src/macos-smart-dns.js";
import {macosNetworkControlSwift} from "../src/macos-network-control.js";

test("packaged Swift sources match the exact generated CLI heredoc bytes", () => {
  const cli=bezMacInstallerScript("https://fixture.invalid","fixture-token");
  const entries=[
    ["network-services","BEZ_SERVICE_SWIFT",macNetworkTool],
    ["smart-dns-preferences","BEZ_SMART_DNS_SWIFT",macosSmartDnsPreferences],
    ["bez-network-control","BEZ_NETWORK_CONTROL_SWIFT",macosNetworkControlSwift],
  ];
  for(const [name,marker,source] of entries){
    const start=cli.indexOf("<<'"+marker+"'\n");
    assert.ok(start>=0,"missing generated heredoc "+marker);
    const bodyStart=start+("<<'"+marker+"'\n").length;
    const end=cli.indexOf("\n"+marker+"\n",bodyStart);
    assert.ok(end>bodyStart,"missing heredoc terminator "+marker);
    const staged=cli.slice(bodyStart,end)+"\n";
    assert.equal(macosNativeComponentSource(name,source),staged,name);
  }
  assert.throws(()=>macosNativeComponentSource("unknown",""),/Unknown/);
});


test("Windows installer embeds the complete shared native client and pinned engine without personal files", () => {
 const source=windowsInstallerSource({artifact:"out/Bez.exe",script:"work/setup.ps1",core:"scripts/desktop/bez-native-install.ps1",payload:"work/native",icon:"icon/app.ico"});
 for(const name of ["bez.exe","bez-tray.exe","bez-native-xray.exe","bez-native-dns.exe","runtime-manifest.json","xray.exe","geoip.dat","geosite.dat","sing-box.exe","engine-manifest.json"]){
  assert.ok(source.includes("File /oname="+name+" "), "missing complete payload component "+name);
 }
 assert.ok(source.includes('Icon "icon/app.ico"'));
 assert.match(source,/RequestExecutionLevel user/);
 assert.match(source,/File \/oname=bez-native-install.ps1/);
 assert.doesNotMatch(source,/File \/r|File \/oname=(?:native-client|config|state|activation)\./);
 assert.equal(renderTemplate("__COMMIT__",{COMMIT:sha}),sha);
});


const archivePowerShell=process.env.BEZ_PWSH||(process.platform==="win32"?"powershell.exe":existsSync("/usr/bin/pwsh")?"/usr/bin/pwsh":"");
test("Windows engine ZIP extraction is independent of Archive module discovery", {skip:!archivePowerShell},async(t)=>{
 const dir=await mkdtemp(path.join(tmpdir(),"bez-archive [literal] space-"));
 try{
  const source=path.join(dir,"extract.ps1");
  // Keep the generated PS5 script ASCII; all literal paths travel through argv.
  await writeFile(source,windowsArchiveExtractionSource());
  const fixture=path.resolve("tests/fixtures/windows-archive-extraction.ps1");
  const result=spawnSync(archivePowerShell,["-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",fixture,source,dir],{encoding:"utf8",timeout:30000,maxBuffer:1024*1024});
  assert.equal(result.status,0,result.stdout+result.stderr);
  const receipt=JSON.parse(result.stdout.trim());
  assert.equal(receipt.schema,"bez.windows.archive.extraction.v1");
  for(const key of ["moduleAutoloadDisabled","binaryBytesPreserved","nestedUnicodeBytesPreserved","literalPathsPassed","overwriteRejected","corruptArchiveRejected","traversalRejected"]){assert.equal(receipt[key],true,key)}
  t.diagnostic(JSON.stringify(receipt));
 }finally{await rm(dir,{recursive:true,force:true})}
});


test("NSIS compile-time paths retain Windows separators and literal dollars",()=>{
 const artifact=String.raw`D:\native space Ω $TEMP $$\Bez.exe`;
 const script=String.raw`D:\native space Ω $TEMP $$\setup.ps1`;
 const core=String.raw`D:\native space Ω $TEMP $$\core.ps1`;
 const source=windowsInstallerSource({artifact,script,core,payload:"fixture/native",icon:"fixture/app.ico"});
 assert.ok(source.includes('OutFile "'+artifact+'"'));
 assert.ok(source.includes('File /oname=setup.ps1 "'+script+'"'));
 assert.ok(source.includes('File /oname=bez-native-install.ps1 "'+core+'"'));
});

import {verifyWindowsInstallerCompiler} from "../scripts/test-windows-installer-compiler.mjs";
const nativeCompiler=process.env.MAKENSIS||(process.platform==="win32"?"makensis":existsSync("/usr/bin/makensis")?"/usr/bin/makensis":"");
test("NSIS compiles the generated installer with native literal paths",{skip:!nativeCompiler},async(t)=>{
 const receipt=await verifyWindowsInstallerCompiler(nativeCompiler);
 assert.ok(receipt.cases.length>=1);
 for(const result of receipt.cases){
  assert.equal(result.compiled,true);assert.equal(result.exactOutputPath,true);
  assert.equal(result.embeddedFiles,15);assert.equal(result.missingSourceRejected,true);
 }
 t.diagnostic(JSON.stringify(receipt));
});

const iconFolder=path.resolve("rust/bez-autoheal/assets/icon");
const pngSize=(png:Buffer)=>[png.readUInt32BE(16),png.readUInt32BE(20)];
test("a Windows program without every image of the icon is refused",async()=>{
 const ico=await readFile(path.join(iconFolder,"app.ico"));
 const last=6+16*(ico.readUInt16LE(4)-1),start=ico.readUInt32LE(last+12);
 assert.equal(carriesIcon(Buffer.concat([Buffer.from("MZ"),ico]),ico),true);
 assert.equal(carriesIcon(Buffer.from("MZ program"),ico),false);
 assert.equal(carriesIcon(ico.subarray(0,start+100),ico),false);
 // The small sizes for lists and the tray, and the large one for the desktop.
 const sizes=Array.from({length:ico.readUInt16LE(4)},(_,index)=>ico[6+16*index]||256);
 for(const size of [16,20,24,32,48,256])assert.ok(sizes.includes(size),"no icon of size "+size);
});
test("the macOS application names its icon and every drawing has the size that iconutil expects",async()=>{
 assert.match(macosAppPlist("1.5.0"),/<key>CFBundleIconFile<\/key><string>Bez<\/string>/);
 assert.match(macosAppPlist("1.5.0"),/<key>CFBundleShortVersionString<\/key><string>1\.5\.0<\/string>/);
 assert.equal(Object.keys(macosIconset).length,10);
 for(const [name,drawing] of Object.entries(macosIconset)){
  const [,points,double]=/^icon_(\d+)x\d+(@2x)?\.png$/.exec(name)!;
  const pixels=Number(points)*(double?2:1);
  assert.deepEqual(pngSize(await readFile(path.join(iconFolder,drawing))),[pixels,pixels],name);
 }
});
