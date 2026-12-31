#!/usr/bin/env node
import {readFile,writeFile,mkdir,chmod,copyFile,readdir,stat,rm,lstat,mkdtemp} from "node:fs/promises";
import {createHash} from "node:crypto";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {buildRuntime,verifyRuntimeFiles,artifactFilename,components} from "./build-native-runtime.mjs";
import {verifyRelease} from "./bez-release-lib.mjs";
import {packageName} from "./desktop-installer-artifacts.mjs";
import path from "node:path";
import {tmpdir} from "node:os";
import {fileURLToPath,pathToFileURL} from "node:url";
const run=promisify(execFile);
// AppleDouble files carry resource forks into the package. The payload is a
// plain runtime tree and must not contain them.
process.env.COPYFILE_DISABLE="1";
const sourceRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
export function parseArgs(args){
 const out={root:sourceRoot,baseUrl:"https://vpn.example.com"};
 for(let i=0;i<args.length;i++){
  const key=({"--root":"root","--out":"out","--platform":"platform","--base-url":"baseUrl","--commit":"commit","--makensis":"makensis","--native-runtime-dir":"nativeRuntimeDir","--cargo-target-dir":"targetDir"})[args[i]];
  if(!key||!args[i+1])throw Error("Usage: build-desktop-installers.mjs --platform macos-arm64|macos-x64|windows-x64|windows-arm64 --out DIR --commit SHA [--root DIR] [--makensis PATH]");
  out[key]=args[++i];
 }
 if(!/^(macos|windows)-(arm64|x64)$/.test(out.platform||"")||!/^[0-9a-f]{40}$/.test(out.commit||"")||!out.out)throw Error("Platform, source commit and output directory are required");
 const base=new URL(out.baseUrl);
 if(base.protocol!=="https:"||base.username||base.password||base.search||base.hash||base.pathname!=="/")throw Error("HTTPS origin required");
 out.baseUrl=base.origin;
 return out;
}
/** The packaged runtime must stay root-owned and readable for the desktop user.
 */
export async function normalizePayloadModes(root){
 const pending=[root];
 while(pending.length){
  const directory=pending.pop();
  for(const entry of await readdir(directory,{withFileTypes:true})){
   const full=path.join(directory,entry.name);
   if(entry.name.startsWith("._")){await rm(full,{force:true});continue;}
   if(entry.isSymbolicLink())continue;
   if(entry.isDirectory()){await chmod(full,0o755);pending.push(full);continue;}
   if(!entry.isFile())continue;
   const mode=(await lstat(full)).mode&0o777;
   await chmod(full,(mode&0o111)?0o755:0o644);
  }
 }
}
export async function verifyFile(file,expected){
 const data=await readFile(file);
 const actual=createHash("sha256").update(data).digest("hex");
 if(actual!==expected)throw Error("Dependency SHA-256 mismatch: "+path.basename(file));
 return actual;
}
async function download(asset,dir,name){
 const file=path.join(dir,name);
 try{await verifyFile(file,asset.sha256);return file}catch{}
 await run("curl",["--fail","--location","--retry","2","--connect-timeout","10","--max-time","180",asset.url,"--output",file],{timeout:200000,maxBuffer:1024*1024});
 await verifyFile(file,asset.sha256);return file;
}
const iconFolder="rust/bez-autoheal/assets/icon";
/** True when a Windows program carries every image of the .ico: the linker and
 * the installer compiler both store the images byte for byte. */
export function carriesIcon(program,ico){
 const count=ico.readUInt16LE(4);
 return count>0&&Array.from({length:count},(_,index)=>6+16*index).every(at=>{
  const start=ico.readUInt32LE(at+12);
  return program.includes(ico.subarray(start,start+ico.readUInt32LE(at+8)));
 });
}
async function requireIcon(program,icon){
 if(!carriesIcon(await readFile(program),await readFile(icon)))throw Error("No application icon in "+path.basename(program));
}
/** Names that iconutil expects, each with the drawing of its real pixel size. */
export const macosIconset=Object.fromEntries([16,32,128,256,512].flatMap(size=>[
 ["icon_"+size+"x"+size+".png","app-"+size+".png"],
 ["icon_"+size+"x"+size+"@2x.png","app-"+size*2+".png"],
]));
export function macosAppPlist(version){
 const words={CFBundleIdentifier:"com.bezrabotnyi.bez.setup",CFBundleName:"BezVPN",CFBundleExecutable:"BezVPN",CFBundleIconFile:"BezVPN",CFBundlePackageType:"APPL",CFBundleShortVersionString:version,CFBundleVersion:version,LSMinimumSystemVersion:"12.0"};
 // It opens the page and leaves, so it needs no place in the Dock.
 return '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
  +Object.entries(words).map(([key,value])=>"<key>"+key+"</key><string>"+value+"</string>").join("")+"<key>LSUIElement</key><true/></dict></plist>";
}
/** Without it the installer puts the application wherever it finds one of the same
 * identity, for example into the earlier Bez.app. */
export function macosComponentPlist(){
 return '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><array><dict><key>RootRelativeBundlePath</key><string>Applications/BezVPN.app</string><key>BundleIsRelocatable</key><false/><key>BundleIsVersionChecked</key><false/><key>BundleHasStrictIdentifier</key><false/><key>BundleOverwriteAction</key><string>upgrade</string></dict></array></plist>';
}
export function windowsArchiveExtractionSource(){
 return "param([string]$Archive,[string]$Destination)\n$ErrorActionPreference='Stop'\nAdd-Type -AssemblyName System.IO.Compression.FileSystem\n[IO.Compression.ZipFile]::ExtractToDirectory($Archive,$Destination)\n";
}
export async function prepareWindowsPayload({root,platform,commit,version,work,nativeRuntimeDir,targetDir}){
 const built=nativeRuntimeDir?{directory:path.resolve(nativeRuntimeDir)}:await buildRuntime({root,out:path.join(work,"native-build"),commit,platform,targetDir});
 const manifest=await verifyRuntimeFiles(built.directory,{commit,platform,version});
 const payload=path.join(work,"native");
 await rm(payload,{recursive:true,force:true});await mkdir(payload,{recursive:true});
 for(const name of components)await copyFile(path.join(built.directory,artifactFilename(platform,name)),path.join(payload,artifactFilename(platform,name)));
 await copyFile(path.join(built.directory,"runtime-manifest.json"),path.join(payload,"runtime-manifest.json"));
 await verifyRuntimeFiles(payload,{commit,platform,version});
 const pins=JSON.parse(await readFile(path.join(root,"scripts/desktop/dependencies.json"),"utf8")).windows?.[platform.split("-")[1]];
 if(!pins?.xray||!pins.singbox)throw Error("Pinned Windows engine is not available for this architecture");
 const unpack=async(pin,name)=>{
  const archive=await download(pin,work,name+".zip"),directory=path.join(work,name);
  await rm(directory,{recursive:true,force:true});await mkdir(directory,{recursive:true});
  if(process.platform==="win32"){
   const extract=path.join(work,"extract.ps1");
   await writeFile(extract,windowsArchiveExtractionSource());
   await run("powershell.exe",["-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",extract,archive,directory],{timeout:60000,maxBuffer:1024*1024});
  }else await run("unzip",["-o","-q",archive,"-d",directory],{timeout:60000});
  return directory;
 };
 const engine=await unpack(pins.xray,"xray"),tunnelRoot=await unpack(pins.singbox,"singbox");
 // REMOVE_AFTER(2027-06-30): clients of 1.5 refuse a version without this file. It lies beside the
 // payload, for the list of the release alone. The archive has one folder named after its version.
 const tunnel=path.join(tunnelRoot,(await readdir(tunnelRoot)).find(name=>name.startsWith("sing-box-"))??"");
 const before=path.join(work,"for-1.5");
 await rm(before,{recursive:true,force:true});await mkdir(before,{recursive:true});
 await copyFile(path.join(tunnel,"sing-box.exe"),path.join(before,"sing-box.exe"));
 const artifacts={};
 for(const [name,from] of [["xray.exe",engine],["geoip.dat",engine],["geosite.dat",engine]]){
  const source=path.join(from,name);
  if(!(await lstat(source)).isFile())throw Error("Incomplete pinned Windows engine payload: "+name);
  await copyFile(source,path.join(payload,name));const bytes=await readFile(path.join(payload,name));
  artifacts[name]={sha256:createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length};
 }
 await writeFile(path.join(payload,"engine-manifest.json"),JSON.stringify({schema:"bez.desktop.engines.v1",platform,xrayArchive:pins.xray,artifacts},null,2)+"\n");
 await writeFile(path.join(payload,"third-party-notices.txt"),"Xray-core v26.12.22\nLicense: Mozilla Public License 2.0\nSource: https://github.com/XTLS/Xray-core/tree/v26.12.22\nThe upstream engine keeps its own package ownership; native runtime updates preserve it.\n\nWintun\nLicense: Prebuilt Binaries License, see LICENSE.Wintun.txt\nSource: https://www.wintun.net\nThe full VPN opens its network card through it.\n");
 await copyFile(path.join(root,"rust/bez-autoheal/assets/wintun/LICENSE.txt"),path.join(payload,"LICENSE.Wintun.txt"));
 try{await copyFile(path.join(engine,"LICENSE"),path.join(payload,"LICENSE.Xray.txt"));}catch(error){if(error.code!=="ENOENT")throw error;}
 return {payload,manifest};
}
// Compile-time File/OutFile paths keep native separators and literal dollar bytes.
function nsisPath(value){return String(value).replaceAll('"','$\\"');}
export function windowsInstallerSource({artifact,payload,icon,site,includeLicense=false}){
 const files=[...components.map(name=>artifactFilename("windows-x64",name)),"runtime-manifest.json","xray.exe","geoip.dat","geosite.dat","engine-manifest.json","third-party-notices.txt","LICENSE.Wintun.txt"];
 if(includeLicense)files.push("LICENSE.Xray.txt");
 // Mark the UTF-8 script independently of the Windows ANSI codepage.
 return "\ufeff"+[
  "Unicode true","Name \"BezVPN\"","Icon \""+nsisPath(icon)+"\"","OutFile \""+nsisPath(artifact)+"\"","RequestExecutionLevel user","SilentInstall silent","SetCompressor /SOLID lzma",
  "Section","InitPluginsDir","SetOutPath \"$PLUGINSDIR\\native\"",
  "Banner::show \"BezVPN устанавливается…\"",
  ...files.map(name=>"File /oname="+name+" \""+nsisPath(path.join(payload,name))+"\""),
  "SetOutPath \"$PLUGINSDIR\"",
  // The client installs itself. The site put a one-time code into the name of
  // this very file, so the client needs the name. It has no window of its own.
  "nsExec::Exec '\"$PLUGINSDIR\\native\\bezvpn.exe\" setup --package \"$EXEPATH\" \""+site+"\"'","Pop $1",
  "Banner::destroy","StrCmp $1 0 bez_done","StrCpy $3 \"\"","ClearErrors",
  "FileOpen $2 \"$PLUGINSDIR\\native\\error.txt\" r","IfErrors bez_tell","FileReadUTF16LE $2 $3","FileClose $2",
  "bez_tell:","MessageBox MB_OK|MB_ICONSTOP \"BezVPN не установился.$\\r$\\n$\\r$\\n$3\"","SetErrorLevel 1","Quit",
  "bez_done:","SetErrorLevel 0","SectionEnd",""
 ].join("\n");
}
export async function buildInstaller(options){
 const {root,platform,commit}=options;
 let sourceReceipt;
 try{sourceReceipt=JSON.parse(await readFile(path.join(root,"bez-release.json"),"utf8"))}catch(error){if(error.code!=="ENOENT")throw error}
 if(sourceReceipt){await verifyRelease(root,{expectedCommit:commit,importModules:false})}
 else{
  const head=(await run("git",["rev-parse","HEAD"],{cwd:root})).stdout.trim();
  const dirty=(await run("git",["status","--porcelain"],{cwd:root})).stdout.trim();
  if(head!==commit||dirty)throw Error("Build installers only from a verified release or clean exact source commit");
 }
 const out=path.resolve(options.out);
 const {BEZ_CLIENT_VERSION:version}=await import(pathToFileURL(path.join(root,"dist/bez-version.js")).href);
 await mkdir(path.join(out,version),{recursive:true});
 if(platform.startsWith("windows")){
  const work=path.join(out,".build-"+platform);
  await mkdir(work,{recursive:true});
  return await buildInstallerInWorkspace(options,{out,version,work});
 }
 // Keep Apple packaging scratch out of retained release directories. A unique
 // system temp path also avoids reusing or deleting another invocation's files.
 const work=await mkdtemp(path.join(tmpdir(),"bez-installer-"));
 try{
  return await buildInstallerInWorkspace(options,{out,version,work});
 }finally{
  await rm(work,{recursive:true,force:true});
 }
}
async function buildInstallerInWorkspace(options,{out,version,work}){
 const {root,platform,commit,baseUrl}=options;
 let artifact,signing="unsigned";
 if(platform.startsWith("windows")){
  artifact=path.join(out,version,packageName(version,platform));
  const {payload}=await prepareWindowsPayload({root,platform,commit,version,work,nativeRuntimeDir:options.nativeRuntimeDir,targetDir:options.targetDir});
  const includeLicense=await lstat(path.join(payload,"LICENSE.Xray.txt")).then(()=>true,()=>false);
  const icon=path.join(root,iconFolder,"app.ico");
  for(const name of components)await requireIcon(path.join(payload,artifactFilename(platform,name)),icon);
  const nsi=windowsInstallerSource({artifact,payload,icon,site:baseUrl,includeLicense});
  const input=path.join(work,"setup.nsi");await writeFile(input,nsi);
  await run(options.makensis||process.env.MAKENSIS||"makensis",[process.platform==="win32"?"/V2":"-V2",input],{timeout:900000,maxBuffer:1024*1024});
  await requireIcon(artifact,icon);
 }else{
  if(process.platform!=="darwin")throw Error("macOS package requires Apple's native toolchain");
  const arch=platform.endsWith("arm64")?"arm64":"x86_64";
  const pins=JSON.parse(await readFile(path.join(root,"scripts/desktop/dependencies.json"),"utf8")).macos[platform.split("-")[1]];
  const payload=path.join(work,"payload"),runtime=path.join(payload,"Library/Application Support/BezVPN/runtime");
  await rm(payload,{recursive:true,force:true});
  await mkdir(runtime,{recursive:true});
  const target=(arch==="arm64"?"aarch64":"x86_64")+"-apple-darwin";
  const targetDir=path.join(work,"cargo");
  await run("cargo",["build","--locked","--release","-p","bez-agent","--target",target,"--target-dir",targetDir],{
   cwd:path.join(root,"rust/bez-autoheal"),timeout:900000,maxBuffer:4*1024*1024,
   env:{...process.env,MACOSX_DEPLOYMENT_TARGET:"12.0",BEZ_RELEASE_VERSION:version,BEZ_SOURCE_COMMIT:commit},
  });
  const nativeArtifacts={};
  for(const name of components){
   const file=artifactFilename(platform,name),destination=path.join(runtime,file);
   await copyFile(path.join(targetDir,target,"release",file),destination);
   await chmod(destination,0o755);const bytes=await readFile(destination);
   nativeArtifacts[name]={sha256:createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length};
  }
  await writeFile(path.join(runtime,"runtime-manifest.json"),JSON.stringify({schema:"bez.runtime.v1",version,sourceCommit:commit,platform,artifacts:nativeArtifacts},null,2)+"\n");
  await writeFile(path.join(runtime,"site"),baseUrl+"\n");
  const xray=await download(pins.xray,work,"xray.zip");
  const xr=path.join(work,"xray");await mkdir(xr,{recursive:true});await run("unzip",["-o","-q",xray,"-d",xr]);
  for(const name of ["xray","geoip.dat","geosite.dat"])await copyFile(path.join(xr,name),path.join(runtime,name));
  await chmod(path.join(runtime,"xray"),0o755);
  await copyFile(path.join(xr,"LICENSE"),path.join(runtime,"LICENSE.Xray.txt"));
  // REMOVE_AFTER(2027-06-30): the signed list still needs this part for 1.5.x;
  // the Mac privilege setup also stages it for rollback from native Xray.
  const sb=await download(pins.singbox,work,"singbox.tar.gz");
  const sbRoot=path.join(work,"singbox");await mkdir(sbRoot,{recursive:true});await run("tar",["-xzf",sb,"-C",sbRoot]);
  const sbDir=(await readdir(sbRoot)).find(x=>x.startsWith("sing-box-"));
  await copyFile(path.join(sbRoot,sbDir,"sing-box"),path.join(runtime,"sing-box"));await chmod(path.join(runtime,"sing-box"),0o755);
  await copyFile(path.join(sbRoot,sbDir,"LICENSE"),path.join(runtime,"LICENSE.sing-box.txt"));
  const app=path.join(payload,"Applications/BezVPN.app/Contents");
  await mkdir(path.join(app,"MacOS"),{recursive:true});
  // The application is the client itself: it sees where it was started from.
  await copyFile(path.join(runtime,"bezvpn"),path.join(app,"MacOS/BezVPN"));await chmod(path.join(app,"MacOS/BezVPN"),0o755);
  const iconset=path.join(work,"BezVPN.iconset");
  await rm(iconset,{recursive:true,force:true});await mkdir(iconset);
  for(const [name,drawing] of Object.entries(macosIconset))await copyFile(path.join(root,iconFolder,drawing),path.join(iconset,name));
  await mkdir(path.join(app,"Resources"),{recursive:true});
  // iconutil fails on a missing or wrong image, so a package cannot lose its icon.
  await run("iconutil",["--convert","icns",iconset,"--output",path.join(app,"Resources/BezVPN.icns")],{timeout:60000});
  await writeFile(path.join(app,"Info.plist"),macosAppPlist(version));
  const scripts=path.join(work,"package-scripts");await mkdir(scripts,{recursive:true});
  const {macosPackagePostinstall}=await import(pathToFileURL(path.join(root,"dist/macos-installer.js")).href);
  if(typeof macosPackagePostinstall!=="function")throw Error("Package privilege setup generator is missing");
  // The package also sets the client up for the person at the computer; the
  // client's own privilege repair (bezvpn-setup) does only the root part.
  await writeFile(path.join(scripts,"postinstall"),macosPackagePostinstall({site:baseUrl}),{mode:0o755});
  await writeFile(path.join(runtime,"bezvpn-setup"),macosPackagePostinstall(),{mode:0o755});
  // The recommended ownership maps every system domain file to root:wheel, so
  // the installed runtime stays trusted. "preserve" would archive the ownership
  // of the builder and leave the package untrusted for the desktop user.
  await normalizePayloadModes(payload);
  // Extended attributes are archived as AppleDouble files and would double the
  // payload with files the runtime never needs. com.apple.provenance is
  // protected, so pkgbuild still stores it as an AppleDouble file on macOS 26.
  await run("/usr/bin/xattr",["-cr",payload],{timeout:120000,maxBuffer:1024*1024});
  artifact=path.join(out,version,packageName(version,platform));
  const bundles=path.join(work,"components.plist");await writeFile(bundles,macosComponentPlist());
  await run("pkgbuild",["--root",payload,"--component-plist",bundles,"--scripts",scripts,"--identifier","com.bezrabotnyi.bez","--version",version,"--install-location","/","--ownership","recommended",artifact],{timeout:180000,maxBuffer:1024*1024});
 }
 const bytes=await readFile(artifact),receipt={schema:"bez.desktop.installer.v1",sourceCommit:commit,version,platform,file:path.basename(artifact),size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),signing,
  // Such a package trusts the key of a test and is refused before a release.
  ...(process.env.BEZ_TEST_RELEASE_KEY?{testBuild:true}:{})};
 await writeFile(artifact+".json",JSON.stringify(receipt,null,2)+"\n");
 return receipt;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{console.log(JSON.stringify(await buildInstaller(parseArgs(process.argv.slice(2))),null,2))}
 catch(error){console.error(error.message);if(error.stderr)console.error(String(error.stderr));process.exitCode=1}
}
