import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,chmodSync,symlinkSync,existsSync,rmSync,lstatSync,readlinkSync,readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {macosPrivilegeSetupShell} from "../src/macos-privileges.js";

const quote=(s:string)=>"'"+s.replaceAll("'","'\\''")+"'";
function runProxyHelper(scenario:string,args:string[]=["proxy-off"]){
 const root=mkdtempSync(join(tmpdir(),"bez-proxy-root-"));
 try{
  const library=join(root,"Library"),support=join(library,"Application Support","BezVPN"),record=join(root,"argv"),body=join(root,"body");
  mkdirSync(join(support,"runtime"),{recursive:true,mode:0o755});
  const native=join(support,"runtime","bez-native-dns");
  const executable="#!/bin/bash\nprintf '%s\\n' \"$@\" > "+quote(record)+"\ncat > "+quote(body)+"\nprintf '%s\\n' '{\"ok\":true}'\n";
  if(scenario==="symlink"){
   const foreign=join(root,"foreign");writeFileSync(foreign,executable,{mode:0o755});symlinkSync(foreign,native);
  }else writeFileSync(native,executable,{mode:0o755});
  if(scenario==="writable-binary")chmodSync(native,0o777);
  if(scenario==="writable-parent")chmodSync(support,0o777);
  if(scenario==="symlink-parent"){
   const link=join(library,"Application Support","Elsewhere");
   mkdirSync(join(link,"runtime"),{recursive:true,mode:0o755});
   rmSync(support,{recursive:true});symlinkSync(link,support);writeFileSync(native,executable,{mode:0o755});
  }
  // Proxy recovery has its own fixed binary and must not wait on a Python tree scan.
  if(scenario==="irrelevant-runtime")mkdirSync(join(support,"runtime","python","bin"),{recursive:true,mode:0o777});
  const uid=scenario==="nonroot"?"501":"0";
  const unowned=scenario==="unowned"?native:"";
  const fixtures="id(){ if [[ \"$1\" == -u ]]; then echo "+uid+"; else command id \"$@\"; fi; }\n"+
   "stat(){ local target=\"${!#}\" mode owner=0; mode=\"$(command stat -c '%a' \"$target\")\" || return 1; [[ \"$target\" != "+quote(unowned)+" ]] || owner=501; case \"$2\" in '%u:%Lp') echo \"$owner:$mode\";; *) return 1;; esac; }\n";
  const shell=macosPrivilegeSetupShell("#!/bin/bash\nexit 0\n",["127.0.0.0/8"]);
  const helper=shell.split("<<'BEZ_HELPER'\n")[1].split("\nBEZ_HELPER\n")[0]
   .replaceAll("/Library",library).replaceAll("__BEZ_PROXY_UID__","501");
  const input='{"schema":"bez.proxy-control.v1","requestId":"fixture"}';
  const r=spawnSync("/bin/bash",["-c",fixtures+"\n"+helper,"helper",...args],{input,encoding:"utf8",timeout:3000});
  return {...r,argv:existsSync(record)?readFileSync(record,"utf8").trim().split("\n"):null,body:existsSync(body)?readFileSync(body,"utf8"):null,input};
 }finally{rmSync(root,{recursive:true,force:true})}
}
test("fixed proxy helper binds the installer's UID and preserves the request body",()=>{
 for(const action of ["proxy-capabilities","proxy-on","proxy-off"]){
  const r=runProxyHelper("safe",[action]);
  assert.equal(r.status,0,r.stderr);
  assert.deepEqual(r.argv,[action,"--owner-uid","501"]);
  assert.equal(r.body,r.input);
 }
});
test("proxy helper rejects untrusted binary paths and caller-selected arguments before exec",()=>{
 for(const scenario of ["symlink","symlink-parent","writable-binary","writable-parent","unowned","nonroot"]){
  const r=runProxyHelper(scenario);
  assert.notEqual(r.status,0,scenario);assert.equal(r.argv,null,scenario);
 }
 for(const args of [["proxy-off","--owner-uid","502"],["proxy-off --owner-uid 502"],["proxy-worker"]]){
  const r=runProxyHelper("safe",args);assert.notEqual(r.status,0);assert.equal(r.argv,null);
 }
});
test("fixed proxy recovery does not depend on an unrelated packaged Python tree",()=>{
 const r=runProxyHelper("irrelevant-runtime");
 assert.equal(r.status,0,r.stderr);assert.deepEqual(r.argv,["proxy-off","--owner-uid","501"]);
});


function runJournalSetup(scenario:string){
 const root=mkdtempSync(join(tmpdir(),"bez-proxy-journal-"));
 try{
  const support=join(root,"support"),journal=join(support,"proxy-state"),user=join(journal,"501"),outside=join(root,"outside");
  mkdirSync(support,{mode:0o755});mkdirSync(outside,{mode:0o700});
  writeFileSync(join(outside,"sentinel"),"keep");
  if(scenario==="symlink")symlinkSync(outside,journal);
  else if(scenario!=="missing"){
   mkdirSync(journal,{mode:0o700});mkdirSync(user,{mode:scenario==="writable"?0o777:0o700});
   if(scenario==="writable")chmodSync(user,0o777);
  }
  const shell=macosPrivilegeSetupShell("#!/bin/bash\nexit 0\n",["127.0.0.0/8"]);
  const start=shell.indexOf('# The journal is root-owned');
  const end=shell.indexOf('\nif [[ -x "$support/runtime/sing-box" ]]',start);
  assert.ok(start>=0&&end>start,"private journal installer is missing");
  const before=existsSync(user)?spawnSync("stat",["-c","%a",user],{encoding:"utf8"}).stdout.trim():null;
  const unowned=scenario==="unowned"?user:"";
  const fixtures='set -euo pipefail\nsupport='+quote(support)+'\nproxy_uid=501\n'+
   'stat(){ local target="${!#}" mode owner=0; mode="$(command stat -c "%a" "$target")" || return 1; [[ "$target" != '+quote(unowned)+' ]] || owner=501; printf "%s:%s\\n" "$owner" "$mode"; }\n'+
   'install(){ local -a args=(); while [[ $# -gt 0 ]]; do case "$1" in -o|-g) shift 2;; *) args+=("$1");shift;; esac; done; command install "${args[@]}"; }\n';
  const result=spawnSync("/bin/bash",["-c",fixtures+shell.slice(start,end)],{encoding:"utf8",timeout:3000});
  const after=existsSync(user)?spawnSync("stat",["-c","%a",user],{encoding:"utf8"}).stdout.trim():null;
  return {...result,before,after,outside:readFileSync(join(outside,"sentinel"),"utf8"),
   rootMode:existsSync(journal)?spawnSync("stat",["-c","%a",journal],{encoding:"utf8"}).stdout.trim():null};
 }finally{rmSync(root,{recursive:true,force:true})}
}
test("installer creates private root journal directories and preserves protected existing directories",()=>{
 for(const scenario of ["missing","safe"]){
  const r=runJournalSetup(scenario);assert.equal(r.status,0,r.stderr);assert.equal(r.after,"700");assert.equal(r.rootMode,"700");
 }
});
test("installer refuses to repair a symlink, writable or foreign-owned journal directory implicitly",()=>{
 for(const scenario of ["symlink","writable","unowned"]){
  const r=runJournalSetup(scenario);assert.notEqual(r.status,0,scenario);assert.equal(r.outside,"keep");
  if(scenario!=="symlink")assert.equal(r.after,r.before,scenario);
 }
});

function runAtomicRootInstall(scenario:string){
 const root=mkdtempSync(join(tmpdir(),"bez-atomic-root-"));
 try{
  const support=join(root,"support"),outside=join(root,"outside"),target=join(support,"component"),source=join(root,"candidate"),calls=join(root,"mktemp-calls");
  mkdirSync(support,{mode:0o755});mkdirSync(outside,{mode:0o755});
  writeFileSync(join(outside,"sentinel"),"outside-before");writeFileSync(source,"new component");
  if(["regular","install-failure","move-failure"].includes(scenario))writeFileSync(target,"old component");
  if(scenario==="directory"){mkdirSync(target);writeFileSync(join(target,"sentinel"),"directory-before");}
  if(scenario==="symlink-file")symlinkSync(join(outside,"sentinel"),target);
  if(scenario==="symlink-directory")symlinkSync(outside,target);
  if(scenario==="dangling-symlink")symlinkSync(join(outside,"missing"),target);
  const beforeLink=["symlink-file","symlink-directory","dangling-symlink"].includes(scenario)?readlinkSync(target):null;
  const shell=macosPrivilegeSetupShell("#!/bin/bash\nexit 0\n",["127.0.0.0/8"]);
  const start=shell.indexOf("install_root() {"),end=shell.indexOf('\nif [[ -f "$stage/sing-box" ]]',start);
  assert.ok(start>=0&&end>start,"atomic installer is missing");
  const fixture='set -euo pipefail\nscenario='+quote(scenario)+'\ntarget='+quote(target)+'\noutside='+quote(outside)+'\ncalls='+quote(calls)+'\n'+
   'mktemp(){ printf "call\\n" >> "$calls"; command mktemp "$@"; }\n'+
   'install(){ local -a args=(); local destination="${!#}"; while [[ $# -gt 0 ]]; do case "$1" in -o|-g) shift 2;; *) args+=("$1");shift;; esac; done; '+
   'if [[ "$scenario" == install-failure ]]; then printf partial > "$destination"; return 31; fi; command install "${args[@]}" || return; '+
   'if [[ "$scenario" == race-symlink ]]; then ln -s "$outside" "$target"; elif [[ "$scenario" == race-directory ]]; then mkdir "$target"; printf "directory-before" > "$target/sentinel"; fi; }\n'+
   'mv(){ [[ "$scenario" != move-failure ]] || return 32; command mv "$@"; }\n';
  const result=spawnSync("/bin/bash",["-c",fixture+shell.slice(start,end)+'\ninstall_root 0755 '+quote(source)+' '+quote(target)+'\n'],{encoding:"utf8",timeout:3000});
  const entry=(()=>{try{return lstatSync(target)}catch{return null}})();
  return {...result,targetType:entry?.isSymbolicLink()?"symlink":entry?.isDirectory()?"directory":entry?.isFile()?"file":"absent",
   contents:entry?.isFile()?readFileSync(target,"utf8"):null,mode:entry?.isFile()?entry.mode&0o777:null,
   beforeLink,link:entry?.isSymbolicLink()?readlinkSync(target):null,
   directoryEntries:entry?.isDirectory()?readdirSync(target).sort():null,
   outside:readFileSync(join(outside,"sentinel"),"utf8"),outsideEntries:readdirSync(outside).sort(),
   ownedTemps:readdirSync(support).filter(name=>name.startsWith("component.")),
   mktempCalls:existsSync(calls)?readFileSync(calls,"utf8").trim().split("\n").length:0};
 }finally{rmSync(root,{recursive:true,force:true})}
}
test("atomic root installer replaces an absent or regular destination",()=>{
 for(const scenario of ["missing","regular"]){
  const r=runAtomicRootInstall(scenario);assert.equal(r.status,0,r.stderr);
  assert.equal(r.targetType,"file");assert.equal(r.contents,"new component");assert.equal(r.mode,0o755);
  assert.deepEqual(r.ownedTemps,[]);assert.deepEqual(r.outsideEntries,["sentinel"]);assert.equal(r.outside,"outside-before");
 }
});
test("atomic root installer rejects links and directories before creating a temporary file",()=>{
 for(const scenario of ["symlink-file","symlink-directory","dangling-symlink","directory"]){
  const r=runAtomicRootInstall(scenario);assert.notEqual(r.status,0,scenario);
  assert.equal(r.mktempCalls,0,scenario);assert.deepEqual(r.ownedTemps,[],scenario);
  assert.equal(r.targetType,scenario==="directory"?"directory":"symlink",scenario);
  if(scenario!=="directory")assert.equal(r.link,r.beforeLink,scenario);
  assert.deepEqual(r.outsideEntries,["sentinel"]);assert.equal(r.outside,"outside-before");
  if(scenario==="directory")assert.deepEqual(r.directoryEntries,["sentinel"]);
 }
});
test("atomic root installer rechecks its destination after install without entering a changed directory",()=>{
 for(const scenario of ["race-symlink","race-directory"]){
  const r=runAtomicRootInstall(scenario);assert.notEqual(r.status,0,scenario);assert.equal(r.mktempCalls,1);
  assert.deepEqual(r.ownedTemps,[]);assert.deepEqual(r.outsideEntries,["sentinel"]);assert.equal(r.outside,"outside-before");
  assert.equal(r.targetType,scenario==="race-symlink"?"symlink":"directory");
  if(scenario==="race-directory")assert.deepEqual(r.directoryEntries,["sentinel"]);
 }
});
test("atomic root installer removes only its temporary file after install or publish failure",()=>{
 for(const scenario of ["install-failure","move-failure"]){
  const r=runAtomicRootInstall(scenario);assert.notEqual(r.status,0,scenario);assert.equal(r.mktempCalls,1);
  assert.deepEqual(r.ownedTemps,[]);assert.equal(r.targetType,"file");assert.equal(r.contents,"old component");
  assert.deepEqual(r.outsideEntries,["sentinel"]);assert.equal(r.outside,"outside-before");
 }
});
