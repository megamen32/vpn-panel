#!/usr/bin/env node
import {readFile,writeFile,mkdir,chmod,copyFile,readdir,stat,rm,lstat} from "node:fs/promises";
import {createHash} from "node:crypto";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {buildRuntime,verifyRuntimeFiles,artifactFilename,components} from "./build-native-runtime.mjs";
import {verifyRelease} from "./bez-release-lib.mjs";
import path from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const run=promisify(execFile);
// AppleDouble files carry resource forks into the package. The payload is a
// plain runtime tree and must not contain them.
process.env.COPYFILE_DISABLE="1";
const sourceRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
const ui={title:"Установка Bez",heading:"Bez для вашего компьютера",login:"Логин",password:"Пароль",status:"Статус установки",install:"Установить и подключить",hint:"Войдите в свой аккаунт VPN Panel. Телеметрия и удалённая поддержка включаются отдельно в настройках.",activationReady:"Персональная активация загружена. Можно установить Bez без ввода пароля.",invalidActivation:"Файл активации не подходит. Войдите по логину и паролю.",progress:"Устанавливаем Bez. Это может занять несколько минут.",complete:"Bez установлен. Открываем приложение.",upgrading:"Обновляем Bez до новой версии. Это может занять минуту.",upgradeFailed:"Не удалось обновить Bez: работает прежняя версия. Закройте окно и откройте Bez ещё раз.",failed:"Установка не завершилась. Проверьте логин, доступ к панели и повторите попытку. Диагностика доступна в Bez."};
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
/** Match the exact here-doc bytes written by the installed CLI. */
export function macosNativeComponentSource(name,source){
 if(!["network-services","smart-dns-preferences","bez-network-control"].includes(name))throw Error("Unknown macOS native component: "+name);
 return ["smart-dns-preferences","bez-network-control"].includes(name)?source.trimEnd()+"\n":source+"\n";
}
/** The packaged runtime must stay root-owned and readable for the desktop user.
 * The python runtime ships with private 0700 directories, so the installed
 * package would be unreadable for the user that runs the client.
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
export function renderTemplate(template,values){
 return template.replace(/__(BASE_URL|VERSION|PLATFORM|UI_B64|COMMIT)__/g,(_,key)=>values[key]);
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
 return '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.bezrabotnyi.bez.setup</string><key>CFBundleName</key><string>Bez</string><key>CFBundleExecutable</key><string>Bez</string><key>CFBundleIconFile</key><string>Bez</string><key>CFBundleShortVersionString</key><string>'+version+'</string><key>CFBundleVersion</key><string>'+version+'</string><key>NSHighResolutionCapable</key><true/><key>CFBundleDocumentTypes</key><array><dict><key>CFBundleTypeName</key><string>Bez Activation</string><key>CFBundleTypeExtensions</key><array><string>bezactivation</string></array><key>CFBundleTypeRole</key><string>Viewer</string></dict></array></dict></plist>';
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
 // The archive has one folder named after its version.
 const tunnel=path.join(tunnelRoot,(await readdir(tunnelRoot)).find(name=>name.startsWith("sing-box-"))??"");
 const artifacts={};
 for(const [name,from] of [["xray.exe",engine],["geoip.dat",engine],["geosite.dat",engine],["sing-box.exe",tunnel]]){
  const source=path.join(from,name);
  if(!(await lstat(source)).isFile())throw Error("Incomplete pinned Windows engine payload: "+name);
  await copyFile(source,path.join(payload,name));const bytes=await readFile(path.join(payload,name));
  artifacts[name]={sha256:createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length};
 }
 await writeFile(path.join(payload,"engine-manifest.json"),JSON.stringify({schema:"bez.desktop.engines.v1",platform,xrayArchive:pins.xray,singboxArchive:pins.singbox,artifacts},null,2)+"\n");
 await writeFile(path.join(payload,"third-party-notices.txt"),"Xray-core v26.6.1\nLicense: Mozilla Public License 2.0\nSource: https://github.com/XTLS/Xray-core/tree/v26.6.1\nThe upstream engine keeps its own package ownership; native runtime updates preserve it.\n\nsing-box v1.13.14\nLicense: GNU General Public License 3.0 or later, see LICENSE.sing-box.txt\nSource: https://github.com/SagerNet/sing-box/tree/v1.13.14\nIt runs as a program of its own and carries the full VPN.\n");
 await copyFile(path.join(tunnel,"LICENSE"),path.join(payload,"LICENSE.sing-box.txt"));
 try{await copyFile(path.join(engine,"LICENSE"),path.join(payload,"LICENSE.Xray.txt"));}catch(error){if(error.code!=="ENOENT")throw error;}
 return {payload,manifest};
}
// Compile-time File/OutFile paths keep native separators and literal dollar bytes.
function nsisPath(value){return String(value).replaceAll('"','$\\"');}
export function windowsInstallerSource({artifact,script,core,payload,icon,includeLicense=false}){
 const files=[...components.map(name=>artifactFilename("windows-x64",name)),"runtime-manifest.json","xray.exe","geoip.dat","geosite.dat","sing-box.exe","engine-manifest.json","third-party-notices.txt","LICENSE.sing-box.txt"];
 if(includeLicense)files.push("LICENSE.Xray.txt");
 // Mark the UTF-8 script independently of the Windows ANSI codepage.
 return "\ufeff"+[
  "Unicode true","Name \"Bez\"","Icon \""+nsisPath(icon)+"\"","OutFile \""+nsisPath(artifact)+"\"","RequestExecutionLevel user","SilentInstall silent","SetCompressor /SOLID lzma",
  "Section","InitPluginsDir","SetOutPath \"$PLUGINSDIR\"","File /oname=setup.ps1 \""+nsisPath(script)+"\"",
  "File /oname=bez-native-install.ps1 \""+nsisPath(core)+"\"","SetOutPath \"$PLUGINSDIR\\native\"",
  ...files.map(name=>"File /oname="+name+" \""+nsisPath(path.join(payload,name))+"\""),
  "SetOutPath \"$PLUGINSDIR\"","StrCpy $0 \"$SYSDIR\\WindowsPowerShell\\v1.0\\powershell.exe\"",
  "IfFileExists \"$WINDIR\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe\" 0 +2",
  "StrCpy $0 \"$WINDIR\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe\"",
  // NSIS inherits PowerShell 7's module paths when launched from pwsh. Let
  // Windows PowerShell rebuild its own defaults before loading native modules.
  // This changes only the installer process; an already absent variable is valid.
  "StrCpy $2 error","System::Call 'kernel32::SetEnvironmentVariableW(w \"PSModulePath\", p 0) i.r2 ?e'",
  "Pop $3","StrCmp $2 error bez_module_path_failed","IntCmp $2 0 0 bez_module_path_ready bez_module_path_ready",
  "StrCmp $3 203 bez_module_path_ready","bez_module_path_failed:","SetErrorLevel 1","Quit","bez_module_path_ready:",
  "ExecWait '\"$0\" -NoProfile -ExecutionPolicy Bypass -STA -File \"$PLUGINSDIR\\setup.ps1\" -PayloadDir \"$PLUGINSDIR\\native\" -ActivationPath \"$EXEDIR\\activation.bezactivation\"' $1",
  "SetErrorLevel $1","SectionEnd",""
 ].join("\n");
}
export async function buildInstaller(options){
 const {root,platform,commit,baseUrl}=options;
 let sourceReceipt;
 try{sourceReceipt=JSON.parse(await readFile(path.join(root,"bez-release.json"),"utf8"))}catch(error){if(error.code!=="ENOENT")throw error}
 if(sourceReceipt){await verifyRelease(root,{expectedCommit:commit,importModules:false})}
 else{
  const head=(await run("git",["rev-parse","HEAD"],{cwd:root})).stdout.trim();
  const dirty=(await run("git",["status","--porcelain"],{cwd:root})).stdout.trim();
  if(head!==commit||dirty)throw Error("Build installers only from a verified release or clean exact source commit");
 }
 const out=path.resolve(options.out),work=path.join(out,".build-"+platform);
 const {BEZ_CLIENT_VERSION:version}=await import(pathToFileURL(path.join(root,"dist/bez-version.js")).href);
 await mkdir(work,{recursive:true});await mkdir(path.join(out,version),{recursive:true});
 const values={BASE_URL:baseUrl,VERSION:version,PLATFORM:platform,COMMIT:commit,UI_B64:Buffer.from(JSON.stringify(ui)).toString("base64")};
 let artifact,signing="unsigned";
 if(platform.startsWith("windows")){
  const template=await readFile(path.join(root,"scripts/desktop/bez-setup.ps1.in"),"utf8");
  const script=path.join(work,"setup.ps1");
  await writeFile(script,Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),Buffer.from(renderTemplate(template,values))]));
  artifact=path.join(out,version,"Bez-"+version+"-"+platform+".exe");
  const {payload}=await prepareWindowsPayload({root,platform,commit,version,work,nativeRuntimeDir:options.nativeRuntimeDir,targetDir:options.targetDir});
  const core=path.join(root,"scripts/desktop/bez-native-install.ps1");
  const includeLicense=await lstat(path.join(payload,"LICENSE.Xray.txt")).then(()=>true,()=>false);
  const icon=path.join(root,iconFolder,"app.ico");
  for(const name of components)await requireIcon(path.join(payload,artifactFilename(platform,name)),icon);
  const nsi=windowsInstallerSource({artifact,script,core,payload,icon,includeLicense});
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
  await copyFile(path.join(targetDir,target,"release/bez"),path.join(runtime,"bez"));
  await chmod(path.join(runtime,"bez"),0o755);
  await copyFile(path.join(targetDir,target,"release/bez-tray"),path.join(runtime,"bez-tray"));
  await chmod(path.join(runtime,"bez-tray"),0o755);
  const nativeArtifacts={};
  for(const name of ["bez","bez-tray","bez-native-xray","bez-native-dns"]){
   const destination=path.join(runtime,name);
   if(name!=="bez"&&name!=="bez-tray")await copyFile(path.join(targetDir,target,"release",name),destination);
   await chmod(destination,0o755);const bytes=await readFile(destination);
   nativeArtifacts[name]={sha256:createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length};
  }
  await writeFile(path.join(runtime,"runtime-manifest.json"),JSON.stringify({schema:"bez.runtime.v1",version,sourceCommit:commit,platform,artifacts:nativeArtifacts},null,2)+"\n");
  const python=await download(pins.python,work,"python.tar.gz");
  await run("tar",["-xzf",python,"-C",runtime],{timeout:60000});
  const xray=await download(pins.xray,work,"xray.zip");
  const xr=path.join(work,"xray");await mkdir(xr,{recursive:true});await run("unzip",["-o","-q",xray,"-d",xr]);
  await copyFile(path.join(xr,"xray"),path.join(runtime,"xray"));await chmod(path.join(runtime,"xray"),0o755);
  const sb=await download(pins.singbox,work,"singbox.tar.gz");
  const sbRoot=path.join(work,"singbox");await mkdir(sbRoot,{recursive:true});await run("tar",["-xzf",sb,"-C",sbRoot]);
  const sbDir=(await readdir(sbRoot)).find(x=>x.startsWith("sing-box-"));
  await copyFile(path.join(sbRoot,sbDir,"sing-box"),path.join(runtime,"sing-box"));await chmod(path.join(runtime,"sing-box"),0o755);
  const {macNetworkTool}=await import(pathToFileURL(path.join(root,"dist/macos-network-services.js")).href);
  const {macosSmartDnsPreferences}=await import(pathToFileURL(path.join(root,"dist/macos-smart-dns.js")).href);
  const {macosNetworkControlSwift}=await import(pathToFileURL(path.join(root,"dist/macos-network-control.js")).href);
  for(const [name,source] of [["network-services",macNetworkTool],["smart-dns-preferences",macosSmartDnsPreferences],["bez-network-control",macosNetworkControlSwift]]){
   const input=path.join(runtime,name+".swift");await writeFile(input,macosNativeComponentSource(name,source));
   await run("xcrun",["swiftc","-target",arch+"-apple-macos12.0",input,"-o",path.join(runtime,name)],{timeout:180000,maxBuffer:1024*1024});
  }
  const app=path.join(payload,"Applications/Bez.app/Contents");
  await mkdir(path.join(app,"MacOS"),{recursive:true});
  const setup=renderTemplate(await readFile(path.join(root,"scripts/desktop/BezSetup.swift.in"),"utf8"),values);
  const input=path.join(work,"BezSetup.swift");await writeFile(input,setup);
  await run("xcrun",["swiftc","-target",arch+"-apple-macos12.0",input,"-o",path.join(app,"MacOS/Bez")],{timeout:180000,maxBuffer:1024*1024});
  const iconset=path.join(work,"Bez.iconset");
  await rm(iconset,{recursive:true,force:true});await mkdir(iconset);
  for(const [name,drawing] of Object.entries(macosIconset))await copyFile(path.join(root,iconFolder,drawing),path.join(iconset,name));
  await mkdir(path.join(app,"Resources"),{recursive:true});
  // iconutil fails on a missing or wrong image, so a package cannot lose its icon.
  await run("iconutil",["--convert","icns",iconset,"--output",path.join(app,"Resources/Bez.icns")],{timeout:60000});
  await writeFile(path.join(app,"Info.plist"),macosAppPlist(version));
  const scripts=path.join(work,"package-scripts");await mkdir(scripts,{recursive:true});
  const {macosPackagePostinstall}=await import(pathToFileURL(path.join(root,"dist/macos-installer.js")).href);
  if(typeof macosPackagePostinstall!=="function")throw Error("Package privilege setup generator is missing");
  // The package postinstall also hands an existing install over to the setup
  // app, which adopts the packaged runtime; the client's own privilege repair
  // (bez-setup-root) must not reopen that app.
  await writeFile(path.join(scripts,"postinstall"),macosPackagePostinstall({openSetupApp:true}),{mode:0o755});
  await writeFile(path.join(runtime,"bez-setup-root"),macosPackagePostinstall(),{mode:0o755});
  // The recommended ownership maps every system domain file to root:wheel, so
  // the installed runtime stays trusted. "preserve" would archive the ownership
  // of the builder and leave the package untrusted for the desktop user.
  await normalizePayloadModes(payload);
  // Extended attributes are archived as AppleDouble files and would double the
  // payload with files the runtime never needs. com.apple.provenance is
  // protected, so pkgbuild still stores it as an AppleDouble file on macOS 26.
  await run("/usr/bin/xattr",["-cr",payload],{timeout:120000,maxBuffer:1024*1024});
  artifact=path.join(out,version,"Bez-"+version+"-"+platform+".pkg");
  await run("pkgbuild",["--root",payload,"--scripts",scripts,"--identifier","com.bezrabotnyi.bez","--version",version,"--install-location","/","--ownership","recommended",artifact],{timeout:180000,maxBuffer:1024*1024});
 }
 const bytes=await readFile(artifact),receipt={schema:"bez.desktop.installer.v1",sourceCommit:commit,version,platform,file:path.basename(artifact),size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),signing};
 await writeFile(artifact+".json",JSON.stringify(receipt,null,2)+"\n");
 return receipt;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{console.log(JSON.stringify(await buildInstaller(parseArgs(process.argv.slice(2))),null,2))}
 catch(error){console.error(error.message);if(error.stderr)console.error(String(error.stderr));process.exitCode=1}
}
